using IntranetAD.Infrastructure;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Proxmox;
using IntranetAD.Services.Vpn;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Users;

/// <summary>
/// Fiche d'un utilisateur. Chaque action recharge le compte et repasse par <see cref="AdminGuard"/> :
/// aucune information de ciblage (DN, état) n'est reprise du formulaire.
/// </summary>
public sealed class DetailsModel(
    DirectoryService directory,
    AdminGuard guard,
    AuditLog audit,
    PortalClock clock,
    VpnService vpn,
    ProxmoxService proxmox,
    MyMachines myMachines) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string Sam { get; set; } = "";
    [BindProperty(SupportsGet = true, Name = "gq")] public string? GroupQuery { get; set; }

    public AdUser? Target { get; private set; }
    public string? GuardError { get; private set; }
    public IReadOnlyList<AdContainer> Containers { get; private set; } = [];
    public PagedResult<AdGroup>? GroupResults { get; private set; }

    /// <summary>Groupes du compte (directs + principal), avec leur type.</summary>
    public IReadOnlyList<AdGroup> UserGroups { get; private set; } = [];
    public PortalClock Clock => clock;
    /// <summary>Ordinateurs attribués à ce compte (« Géré par »).</summary>
    public IReadOnlyList<AdComputer> Machines { get; private set; } = [];

    public bool IsSelf => Target is not null && LdapSyntax.SameDn(Target.Dn, ActorDn);

    // VPN
    public bool VpnEnabled => vpn.Enabled;
    public List<VpnPeerView> VpnPeers { get; private set; } = [];
    public IReadOnlyList<WgConfiguration> VpnConfigurations { get; private set; } = [];
    public string? VpnError { get; private set; }
    public string? VpnDefaultConfiguration => vpn.Options.DefaultConfiguration;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        try
        {
            Target = directory.FindUserBySam(Sam);
            if (Target is null)
            {
                FlashErr("Utilisateur introuvable.");
                return RedirectToPage("Index");
            }

            Machines = myMachines.For(Target.Dn, fresh: true);

            try { guard.EnsureManageable(Target, User); }
            catch (DirectoryOperationFailedException ex) { GuardError = ex.Message; }

            if (GuardError is null)
            {
                Containers = directory.ListContainers(includeProtection: false);
                UserGroups = directory.GetGroupsByDns(Target.AllGroups)
                    .OrderByDescending(g => Target.IsPrimaryGroup(g.Dn))
                    .ThenBy(g => g.Cn, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (GroupQuery is not null || Request.Query.ContainsKey("gq"))
                    GroupResults = directory.SearchGroups(GroupQuery, directory.Options.EffectiveGroupBase, 1, 50);

                if (vpn.Enabled)
                {
                    try
                    {
                        VpnPeers = await vpn.GetUserPeersAsync(Target.Sam, ct);
                        VpnConfigurations = await vpn.GetConfigurationsAsync(ct);
                    }
                    catch (WgDashboardException ex)
                    {
                        VpnError = ex.Message;
                    }
                }
            }
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
            return RedirectToPage("Index");
        }
        return Page();
    }

    public IActionResult OnPostUpdate(string? givenName, string? sn, string? displayName, string? mail, string? telephone,
        string? website, string? address, string? description, bool expNever, string? expDate, string? expTime) =>
        Act("user.update", u =>
        {
            var changes = ProfileChanges.Build(u,
                new ProfileFields(givenName, sn, mail, telephone, website, address, displayName, description),
                includeAdminFields: true, out var error);
            if (error is not null) throw new DirectoryOperationFailedException(error);

            DateTimeOffset? wantedExpiry = u.AccountExpires;
            if (expNever)
            {
                wantedExpiry = null;
            }
            else if (!string.IsNullOrWhiteSpace(expDate))
            {
                if (!clock.TryParseLocal(expDate, expTime, out var parsed))
                    throw new DirectoryOperationFailedException("Date ou heure d'expiration invalide.");
                wantedExpiry = parsed;
            }
            var expiryChanged = !SameMinute(wantedExpiry, u.AccountExpires);

            if (changes.Count == 0 && !expiryChanged) return "Aucune modification à enregistrer.";
            if (changes.Count > 0) directory.UpdateAttributes(u.Dn, changes);
            if (expiryChanged) directory.SetAccountExpiration(u.Dn, wantedExpiry);
            return "Utilisateur mis à jour.";
        });

    public Task<IActionResult> OnPostSetEnabledAsync(bool enabled, CancellationToken ct) =>
        ActAsync(enabled ? "user.enable" : "user.disable", async u =>
        {
            if (!enabled) guard.EnsureNotSelf(u, User, "désactiver");
            directory.SetEnabled(u.Dn, enabled);
            var msg = enabled ? "Compte activé." : "Compte désactivé.";
            return msg + await SyncVpn(u.Sam, enabled ? VpnChange.Resume : VpnChange.Suspend, ct)
                + await proxmox.ApplyAccountChangeAsync(u.Sam, enabled, "compte désactivé depuis le portail", ct);
        });

    public IActionResult OnPostUnlock() =>
        Act("user.unlock", u =>
        {
            directory.Unlock(u.Dn);
            return "Compte déverrouillé.";
        });

    public IActionResult OnPostResetPassword(string? newPassword, string? confirmPassword, bool mustChange) =>
        Act("user.reset-password", u =>
        {
            if (string.IsNullOrEmpty(newPassword)) throw new DirectoryOperationFailedException("Nouveau mot de passe requis.");
            if (newPassword != confirmPassword) throw new DirectoryOperationFailedException("La confirmation ne correspond pas.");
            directory.ResetPassword(u.Dn, newPassword, mustChange);
            return mustChange
                ? "Mot de passe réinitialisé (changement obligatoire à la prochaine connexion)."
                : "Mot de passe réinitialisé.";
        });

    public IActionResult OnPostRename(string? newCn) =>
        Act("user.rename", u =>
        {
            var cn = newCn?.Trim();
            if (!InputRules.IsValidName(cn)) throw new DirectoryOperationFailedException("Nouveau nom (CN) invalide : 1 à 64 caractères.");
            var newDn = directory.RenameCn(u.Dn, cn!);
            audit.Success("user.rename.result", newDn);
            return "Nom (CN) modifié.";
        });

    public IActionResult OnPostMove(string? targetOu) =>
        Act("user.move", u =>
        {
            var destination = guard.RequireManagedContainer(targetOu);
            if (LdapSyntax.SameDn(LdapSyntax.Parent(u.Dn), destination)) return "Le compte est déjà à cet emplacement.";
            directory.Move(u.Dn, destination);
            return "Utilisateur déplacé.";
        });

    public IActionResult OnPostAddGroup(string? groupDn) =>
        Act("user.group.add", u =>
        {
            var g = guard.RequireGroupForMembership(groupDn, User);
            if (u.IsMemberOf(g.Dn))
                throw new DirectoryOperationFailedException(u.IsPrimaryGroup(g.Dn)
                    ? $"{g.Cn} est déjà le groupe principal de ce compte."
                    : $"Ce compte est déjà membre de {g.Cn}.");
            directory.AddMember(g.Dn, u.Dn);
            return $"Ajouté au groupe {g.Cn}.";
        }, fragment: "groupes");

    public IActionResult OnPostRemoveGroup(string? groupDn) =>
        Act("user.group.remove", u =>
        {
            var g = guard.RequireGroupForMembership(groupDn, User);
            if (u.IsPrimaryGroup(g.Dn))
                throw new DirectoryOperationFailedException(
                    $"{g.Cn} est le groupe principal de ce compte : l'AD interdit de l'en retirer. Choisissez d'abord un autre groupe principal.");
            directory.RemoveMember(g.Dn, u.Dn);
            return $"Retiré du groupe {g.Cn}.";
        }, fragment: "groupes");

    public IActionResult OnPostSetPrimary(string? groupDn) =>
        Act("user.group.primary", u =>
        {
            var g = guard.RequireGroupForMembership(groupDn, User);
            if (u.IsPrimaryGroup(g.Dn)) return $"{g.Cn} est déjà le groupe principal.";
            if (!g.CanBePrimary)
                throw new DirectoryOperationFailedException(
                    $"{g.Cn} ne peut pas être groupe principal : l'AD exige un groupe de sécurité global ou universel du domaine (pas un groupe intégré ni de distribution).");
            if (!u.MemberOf.Any(m => LdapSyntax.SameDn(m, g.Dn)))
                throw new DirectoryOperationFailedException($"Le compte doit d'abord être membre direct de {g.Cn}.");
            var userDomain = u.Sid is { } sid && sid.LastIndexOf('-') is > 0 and var i ? sid[..i] : null;
            if (userDomain is null || g.DomainSid != userDomain)
                throw new DirectoryOperationFailedException("Ce groupe n'appartient pas au domaine du compte.");

            var previous = u.PrimaryGroupDn is { } p ? LdapSyntax.FirstValue(p) : "l'ancien groupe";
            directory.SetPrimaryGroup(u.Dn, g.Rid!.Value);
            return $"Groupe principal : {g.Cn}. Le compte reste membre de {previous}.";
        }, fragment: "groupes");

    public async Task<IActionResult> OnPostDeleteAsync(string? confirmSam)
    {
        try
        {
            var u = guard.RequireManageableUser(Sam, User);
            guard.EnsureNotSelf(u, User, "supprimer");
            if (!string.Equals(confirmSam?.Trim(), u.Sam, StringComparison.OrdinalIgnoreCase))
                throw new DirectoryOperationFailedException("Confirmation incorrecte : saisissez exactement l'identifiant du compte.");

            var vpnNote = await SyncVpn(u.Sam, VpnChange.Remove, HttpContext.RequestAborted)
                + await proxmox.ApplyAccountChangeAsync(u.Sam, false, "compte supprimé depuis le portail", HttpContext.RequestAborted);
            directory.Delete(u.Dn);
            audit.Success("user.delete", u.Dn);
            FlashOk($"Utilisateur {u.Sam} supprimé.{vpnNote}");
            return RedirectToPage("Index", new { q = "*" });
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("user.delete", Sam, ex.Message);
            FlashErr(ex.Message);
            return RedirectToPage(new { sam = Sam });
        }
    }

    // ================================================================== VPN

    public Task<IActionResult> OnPostVpnCreateAsync(string? configuration, string? device, bool psk, string? address,
        string? dns, string? routes, int? keepalive, CancellationToken ct) =>
        ActAsync("vpn.peer.create", async u =>
        {
            guard.EnsureVpnManageable(u, User);
            var peer = await vpn.CreateForUserAsync(u.Sam, configuration ?? "",
                new VpnPeerRequest(device ?? "", Blank(address), Blank(dns), Blank(routes), null, keepalive, psk),
                User.Identity?.Name ?? "?", ct);
            return $"Accès VPN créé ({peer.AllowedIp}). L'utilisateur peut le télécharger depuis « Mon VPN ».";
        }, fragment: "vpn");

    public Task<IActionResult> OnPostVpnSetEnabledAsync(string? pc, string? pid, bool enabled, CancellationToken ct) =>
        ActAsync(enabled ? "vpn.peer.enable" : "vpn.peer.disable", async u =>
        {
            RequireOwnPeer(u, pc, pid);
            await vpn.SetEnabledAsync(pc!, pid!, enabled, ct);
            return enabled ? "Accès VPN réactivé." : "Accès VPN désactivé.";
        }, fragment: "vpn");

    public Task<IActionResult> OnPostVpnDeleteAsync(string? pc, string? pid, CancellationToken ct) =>
        ActAsync("vpn.peer.delete", async u =>
        {
            RequireOwnPeer(u, pc, pid);
            await vpn.DeleteAsync(pc!, pid!, ct);
            return "Accès VPN supprimé.";
        }, fragment: "vpn");

    private void RequireOwnPeer(AdUser u, string? configuration, string? peerId)
    {
        guard.EnsureVpnManageable(u, User);
        var a = configuration is null || peerId is null ? null : vpn.FindAssignment(configuration, peerId);
        if (a is null || !string.Equals(a.Sam, u.Sam, StringComparison.OrdinalIgnoreCase))
            throw new WgDashboardException("Ce peer n'est pas rattaché à ce compte.");
    }

    private enum VpnChange { Suspend, Resume, Remove }

    /// <summary>Répercute un changement de compte sur ses accès VPN. Ne bloque jamais l'action AD.</summary>
    private async Task<string> SyncVpn(string sam, VpnChange change, CancellationToken ct)
    {
        if (!vpn.Enabled || vpn.CountForUser(sam) == 0) return "";
        try
        {
            var n = change switch
            {
                VpnChange.Suspend => await vpn.SuspendUserAsync(sam, "compte désactivé depuis le portail", ct),
                VpnChange.Resume => await vpn.ResumeUserAsync(sam, ct),
                _ => await vpn.RemoveUserAsync(sam, ct),
            };
            return n == 0 ? "" : change switch
            {
                VpnChange.Suspend => $" {n} accès VPN désactivé(s).",
                VpnChange.Resume => $" {n} accès VPN réactivé(s).",
                _ => $" {n} accès VPN supprimé(s).",
            };
        }
        catch (WgDashboardException ex)
        {
            // La synchronisation périodique rattrapera l'écart.
            return $" Attention, VPN non mis à jour : {ex.Message}";
        }
    }

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private async Task<IActionResult> ActAsync(string action, Func<AdUser, Task<string>> operation, string? fragment = null)
    {
        try
        {
            var u = guard.RequireManageableUser(Sam, User);
            var message = await operation(u);
            audit.Success(action, u.Dn);
            FlashOk(message);
        }
        catch (Exception ex) when (ex is DirectoryOperationFailedException or WgDashboardException)
        {
            audit.Failure(action, Sam, ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage("Details", null, new { sam = Sam }, fragment);
    }

    private IActionResult Act(string action, Func<AdUser, string> operation, string? fragment = null)
    {
        try
        {
            var u = guard.RequireManageableUser(Sam, User);
            var message = operation(u);
            audit.Success(action, u.Dn);
            FlashOk(message);
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure(action, Sam, ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage("Details", null, new { sam = Sam }, fragment);
    }

    private static bool SameMinute(DateTimeOffset? a, DateTimeOffset? b) =>
        (a, b) switch
        {
            (null, null) => true,
            ({ } x, { } y) => Math.Abs((x - y).TotalMinutes) < 1,
            _ => false,
        };
}
