using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Proxmox;
using IntranetAD.Services.Vpn;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace IntranetAD.Pages.Admin.Users;

public sealed class IndexModel(
    DirectoryService directory,
    AdminGuard guard,
    AuditLog audit,
    IOptions<PortalOptions> portal,
    VpnService vpn,
    ProxmoxService proxmox) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    [BindProperty(SupportsGet = true)] public UserStateFilter State { get; set; } = UserStateFilter.All;
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;

    public PagedResult<AdUser>? Result { get; private set; }
    public string ManagedBase => directory.Options.ManagedBaseDn;
    public IReadOnlyList<AdContainer> Containers { get; private set; } = [];

    public void OnGet()
    {
        // Liste vide tant qu'aucune recherche n'est lancée (comme l'ancien portail).
        // Un champ vide arrive en null : on se fie à la présence des paramètres (= "tout").
        if (Q is null && !Request.Query.ContainsKey("q") && !Request.Query.ContainsKey("state")) return;
        try
        {
            Result = directory.SearchUsers(Q, State, PageNumber, portal.Value.AdminPageSize);
            Containers = directory.ListContainers(includeProtection: false);
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
        }
    }

    public async Task<IActionResult> OnPostBulkAsync(List<string>? sams, string? bulkAction, string? targetOu, CancellationToken ct)
    {
        sams = (sams ?? []).Where(s => !string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.OrdinalIgnoreCase).Take(500).ToList();
        if (sams.Count == 0)
        {
            FlashErr("Aucun compte sélectionné.");
            return Back();
        }
        if (bulkAction is not ("enable" or "disable" or "unlock" or "move" or "delete"))
        {
            FlashErr("Action inconnue.");
            return Back();
        }

        string? destination = null;
        if (bulkAction == "move")
        {
            try
            {
                destination = guard.RequireManagedContainer(targetOu);
            }
            catch (DirectoryOperationFailedException ex)
            {
                FlashErr(ex.Message);
                return Back();
            }
        }

        int ok = 0, ko = 0;
        var errors = new List<string>();
        foreach (var sam in sams)
        {
            try
            {
                var u = guard.RequireManageableUser(sam, User);
                switch (bulkAction)
                {
                    case "enable":
                        directory.SetEnabled(u.Dn, true);
                        await VpnSafe(() => vpn.ResumeUserAsync(u.Sam, ct));
                        await proxmox.ApplyAccountChangeAsync(u.Sam, true, "", ct);
                        break;
                    case "disable":
                        guard.EnsureNotSelf(u, User, "désactiver");
                        directory.SetEnabled(u.Dn, false);
                        await VpnSafe(() => vpn.SuspendUserAsync(u.Sam, "compte désactivé depuis le portail", ct));
                        await proxmox.ApplyAccountChangeAsync(u.Sam, false, "compte désactivé depuis le portail", ct);
                        break;
                    case "unlock": directory.Unlock(u.Dn); break;
                    case "move": directory.Move(u.Dn, destination!); break;
                    case "delete":
                        guard.EnsureNotSelf(u, User, "supprimer");
                        await VpnSafe(() => vpn.RemoveUserAsync(u.Sam, ct));
                        await proxmox.ApplyAccountChangeAsync(u.Sam, false, "compte supprimé depuis le portail", ct);
                        directory.Delete(u.Dn);
                        break;
                }
                audit.Success($"user.bulk.{bulkAction}", u.Dn);
                ok++;
            }
            catch (DirectoryOperationFailedException ex)
            {
                audit.Failure($"user.bulk.{bulkAction}", sam, ex.Message);
                if (errors.Count < 3) errors.Add($"{sam} : {ex.Message}");
                ko++;
            }
        }

        var msg = $"Action « {bulkAction} » : {ok} réussie(s), {ko} échec(s).";
        if (ko > 0) FlashErr(msg + " " + string.Join(" · ", errors));
        else FlashOk(msg);
        return Back();
    }

    /// <summary>Répercussion VPN « au mieux » : la synchronisation périodique rattrape un éventuel échec.</summary>
    private async Task VpnSafe(Func<Task<int>> action)
    {
        if (!vpn.Enabled) return;
        try { await action(); }
        catch (WgDashboardException) { /* rattrapé par VpnSyncService */ }
    }

    private IActionResult Back() => RedirectToPage(new { q = Q, state = State, p = PageNumber });
}
