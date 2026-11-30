using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Wapt;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Wapt;

/// <summary>
/// Onglet WAPT (administrateurs du portail) : connexion avec un compte WAPT, puis consultation des postes.
/// Le mot de passe n'est jamais gardé ; seule la session (certificat temporaire + cookie) vit en mémoire.
/// </summary>
public sealed class IndexModel(
    WaptSettings settings,
    WaptClient client,
    WaptSessionStore sessions,
    LoginThrottle throttle,
    AuditLog audit,
    PortalClock clock) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    [BindProperty(SupportsGet = true)] public string? State { get; set; }

    public bool Configured => settings.Configured;
    public WaptSession? Session { get; private set; }
    public IReadOnlyList<WaptHost> Hosts { get; private set; } = [];
    public int TotalHosts { get; private set; }
    public string? Error { get; private set; }
    public PortalClock Clock => clock;

    public async Task OnGetAsync(bool refresh, CancellationToken ct)
    {
        Session = sessions.Get(ActorDn);
        if (Session is null) return;
        try
        {
            var all = await client.GetHostsAsync(Session, ct, fresh: refresh);
            TotalHosts = all.Count;
            IEnumerable<WaptHost> q = all;
            if (!string.IsNullOrWhiteSpace(Q))
            {
                var t = Q.Trim();
                q = q.Where(h => Has(h.Name, t) || Has(h.Fqdn, t) || Has(h.LastUser, t) || Has(h.AdOu, t) || Has(h.Description, t)
                                 || h.ConnectedUsers.Any(u => Has(u, t)));
            }
            q = State switch
            {
                "errors" => q.Where(h => h.HasErrors),
                "upgrade" => q.Where(h => h.NeedsUpgrade),
                _ => q,
            };
            Hosts = q.ToList();
        }
        catch (WaptException ex)
        {
            if (ex.SessionEnded) { sessions.Remove(ActorDn); Session = null; }
            Error = ex.Message;
        }
    }

    public async Task<IActionResult> OnPostLoginAsync(string? waptUser, string? waptPassword, bool longMode, CancellationToken ct)
    {
        var portalUser = User.Identity?.Name ?? "?";
        if (throttle.GetRemainingBlock("wapt", portalUser, ClientIp) is not null)
        {
            FlashErr("Trop de tentatives de connexion à WAPT. Réessayez plus tard.");
            return RedirectToPage();
        }
        try
        {
            var session = await client.LoginAsync(waptUser ?? "", waptPassword ?? "", longMode, ct);
            sessions.Set(ActorDn, session);
            throttle.Reset("wapt", portalUser, ClientIp);
            audit.Success("wapt.login", session.WaptUser, longMode ? "4 h" : "30 min");
            FlashOk($"Connecté à WAPT ({session.WaptUser}) jusqu'à {clock.Format(session.ExpiresAt)}"
                    + (longMode ? "." : ", prolongé à chaque consultation."));
        }
        catch (WaptException ex)
        {
            throttle.RegisterFailure("wapt", portalUser, ClientIp);
            audit.Failure("wapt.login", waptUser?.Trim() ?? "?", ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostLogoutAsync()
    {
        var s = sessions.Get(ActorDn);
        if (s is not null)
        {
            await client.LogoutAsync(s);
            sessions.Remove(ActorDn);
            audit.Success("wapt.logout", s.WaptUser);
        }
        FlashOk("Déconnecté de WAPT.");
        return RedirectToPage();
    }

    private static bool Has(string? value, string term) => value?.Contains(term, StringComparison.OrdinalIgnoreCase) == true;
}
