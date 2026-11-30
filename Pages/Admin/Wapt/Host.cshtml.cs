using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Services;
using IntranetAD.Services.Wapt;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Wapt;

/// <summary>Détail d'un poste WAPT : informations et paquets installés (lecture seule).</summary>
public sealed class HostModel(WaptClient client, WaptSessionStore sessions, DirectoryService directory, PortalClock clock) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string Uuid { get; set; } = "";

    public WaptHost? Host { get; private set; }
    public IReadOnlyList<WaptPackage> Packages { get; private set; } = [];
    public AdComputer? Computer { get; private set; }
    public string? Error { get; private set; }
    public PortalClock Clock => clock;

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        var s = sessions.Get(ActorDn);
        if (s is null) return RedirectToPage("Index");
        try
        {
            Host = (await client.GetHostsAsync(s, ct)).FirstOrDefault(h => string.Equals(h.Uuid, Uuid, StringComparison.OrdinalIgnoreCase));
            if (Host is null)
            {
                FlashErr("Poste introuvable dans WAPT.");
                return RedirectToPage("Index");
            }
            Packages = await client.GetPackagesAsync(s, Host.Uuid, ct);
            try { Computer = directory.FindComputer(Host.Name); }
            catch (DirectoryOperationFailedException) { /* lien AD facultatif */ }
        }
        catch (WaptException ex)
        {
            if (ex.SessionEnded) { sessions.Remove(ActorDn); return RedirectToPage("Index"); }
            Error = ex.Message;
        }
        return Page();
    }
}
