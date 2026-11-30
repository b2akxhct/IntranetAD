using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Wapt;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin;

/// <summary>Paramètres du portail modifiables à chaud (réservé aux administrateurs du portail).</summary>
public sealed class SettingsModel(HttpAccessPolicy http, AuditLog audit, PortalClock clock, WaptSettings wapt, WaptClient waptClient) : AppPageModel
{
    public WaptSettings Wapt => wapt;

    public static readonly int[] DurationsHours = [1, 4, 24, 72];
    public const int DefaultHours = 4;

    public HttpAccessPolicy Http => http;
    public PortalClock Clock => clock;

    /// <summary>Comment la page actuelle est consultée.</summary>
    public string CurrentTransport =>
        Request.IsHttps ? "HTTPS"
        : HttpAccessPolicy.IsInsecureRemote(HttpContext) ? "HTTP depuis le réseau"
        : "HTTP local (sur le serveur)";

    public bool CurrentRequestInsecure => HttpAccessPolicy.IsInsecureRemote(HttpContext);

    public void OnGet()
    {
    }

    public IActionResult OnPostAllowHttp(int hours)
    {
        if (!http.ConfigRequiresHttps)
        {
            FlashErr("Le HTTP est déjà autorisé en permanence par la configuration (Security:RequireHttps=false).");
            return RedirectToPage();
        }
        if (!DurationsHours.Contains(hours))
        {
            FlashErr("Durée invalide.");
            return RedirectToPage();
        }

        http.Allow(TimeSpan.FromHours(hours), User.Identity?.Name ?? "?");
        audit.Success("settings.http.allow", "accès HTTP", $"{hours} h, jusqu'au {clock.Format(http.AllowedUntil)}");
        FlashOk($"Connexion en HTTP autorisée jusqu'au {clock.Format(http.AllowedUntil)}.");
        return RedirectToPage();
    }

    public IActionResult OnPostWaptSave(string? waptUrl, string? waptThumbprint)
    {
        if (string.IsNullOrWhiteSpace(waptUrl))
        {
            wapt.Save(null, null);
            audit.Success("settings.wapt", "WAPT", "désactivé");
            FlashOk("Intégration WAPT désactivée.");
            return RedirectToPage(null, null, null, "wapt");
        }
        if (WaptSettings.Validate(waptUrl, waptThumbprint) is { } problem)
        {
            FlashErr(problem);
            return RedirectToPage(null, null, null, "wapt");
        }
        wapt.Save(waptUrl, waptThumbprint);
        audit.Success("settings.wapt", "WAPT", $"{wapt.Url}{(wapt.Thumbprint is null ? "" : " (empreinte épinglée)")}");
        FlashOk("Réglages WAPT enregistrés. Utilisez « Tester » pour vérifier la connexion.");
        return RedirectToPage(null, null, null, "wapt");
    }

    public async Task<IActionResult> OnPostWaptTestAsync(CancellationToken ct)
    {
        try { FlashOk(await waptClient.PingAsync(ct)); }
        catch (WaptException ex) { FlashErr(ex.Message); }
        return RedirectToPage(null, null, null, "wapt");
    }

    public IActionResult OnPostRevokeHttp()
    {
        http.Revoke(User.Identity?.Name ?? "?");
        audit.Success("settings.http.revoke", "accès HTTP");
        FlashOk("Connexion en HTTP désactivée : seuls HTTPS et http://localhost restent possibles.");
        // Consultée en HTTP depuis le réseau, la page suivante déconnectera ce poste (HttpAccessMiddleware).
        return RedirectToPage();
    }
}
