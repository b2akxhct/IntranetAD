using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Wapt;
using IntranetAD.Web;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Machines;

/// <summary>
/// Fiche d'un ordinateur : attribution à un compte (« Géré par ») et déplacement d'OU.
/// Chaque action recharge l'ordinateur et repasse par <see cref="AdminGuard"/>.
/// </summary>
public sealed class DetailsModel(
    DirectoryService directory,
    AdminGuard guard,
    AuditLog audit,
    MyMachines myMachines,
    PortalClock clock,
    WaptSettings waptSettings,
    WaptSessionStore waptSessions,
    WaptClient waptClient) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string Name { get; set; } = "";

    public AdComputer? Computer { get; private set; }
    public AdUserRef? Owner { get; private set; }
    public string? ReadOnlyReason { get; private set; }
    public IReadOnlyList<AdContainer> Destinations { get; private set; } = [];
    public PortalClock Clock => clock;
    public string ManagedBase => directory.Options.ManagedBaseDn;

    /// <summary>WAPT : null = pas configuré ou pas autorisé ; sinon état de la connexion et poste trouvé.</summary>
    public bool WaptAvailable { get; private set; }
    public bool WaptConnected { get; private set; }
    public WaptHost? WaptHost { get; private set; }
    public string? WaptError { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        try
        {
            Computer = directory.FindComputer(Name);
            if (Computer is null)
            {
                FlashErr("Machine introuvable.");
                return RedirectToPage("Index");
            }
            ReadOnlyReason = guard.ComputerReadOnlyReason(Computer);
            if (Computer.ManagedBy is { } m) Owner = directory.GetUserRefs([m]).GetValueOrDefault(m);
            if (ReadOnlyReason is null)
            {
                var extra = directory.Options.ComputerContainers
                    .Select(c => directory.GetContainerDn(c))
                    .Where(c => c is not null)
                    .Select(c => new AdContainer(c!, LdapSyntax.FirstValue(c!), null, "container", 0, null));
                Destinations = directory.ListContainers(includeProtection: false)
                    .Concat(extra)
                    .Where(c => !LdapSyntax.SameDn(c.Dn, Computer.Container))
                    .ToList();
            }
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
        }

        WaptAvailable = Computer is not null && waptSettings.Configured && User.IsInRole(Roles.Admin);
        if (WaptAvailable && waptSessions.Get(ActorDn) is { } ws)
        {
            WaptConnected = true;
            try
            {
                WaptHost = (await waptClient.GetHostsAsync(ws, ct)).FirstOrDefault(h =>
                    string.Equals(h.Name, Computer!.Name, StringComparison.OrdinalIgnoreCase)
                    || (Computer.DnsHostName is { } dns && string.Equals(h.Fqdn, dns, StringComparison.OrdinalIgnoreCase)));
            }
            catch (WaptException ex)
            {
                if (ex.SessionEnded) { waptSessions.Remove(ActorDn); WaptConnected = false; }
                else WaptError = ex.Message;
            }
        }
        return Page();
    }

    public IActionResult OnPostAssign(string? sam) =>
        Act("computer.assign", c =>
        {
            var u = guard.RequireComputerOwner(sam);
            directory.SetComputerManager(c.Dn, u.Dn);
            myMachines.Forget(c.ManagedBy, u.Dn);
            return ($"{c.Name} est attribuée à {u.Label} ({u.Sam}).", u.Sam);
        });

    public IActionResult OnPostUnassign() =>
        Act("computer.unassign", c =>
        {
            if (c.ManagedBy is null) return ("Cette machine n'était attribuée à personne.", null);
            directory.SetComputerManager(c.Dn, null);
            myMachines.Forget(c.ManagedBy);
            return ($"{c.Name} n'est plus attribuée.", LdapSyntax.FirstValue(c.ManagedBy));
        });

    public IActionResult OnPostMove(string? targetOu) =>
        Act("computer.move", c =>
        {
            var dest = guard.RequireComputerDestination(targetOu);
            if (LdapSyntax.SameDn(dest, c.Container)) return ("La machine est déjà à cet emplacement.", null);
            directory.Move(c.Dn, dest);
            myMachines.Forget(c.ManagedBy);
            return ($"{c.Name} déplacée vers {string.Join(" › ", Ui.ContainerPath(dest, directory.Options.ManagedBaseDn))}. "
                    + "Les stratégies de groupe de ce nouvel emplacement s'appliqueront au prochain démarrage de la machine.", dest);
        });

    private IActionResult Act(string action, Func<AdComputer, (string Message, string? Detail)> operation)
    {
        try
        {
            var c = guard.RequireManageableComputer(Name);
            var (message, detail) = operation(c);
            audit.Success(action, c.Dn, detail);
            FlashOk(message);
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure(action, Name, ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage("Details", new { name = Name });
    }
}
