using IntranetAD.Services;
using IntranetAD.Services.Wapt;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Account;

public sealed class LogoutModel(AuditLog audit, WaptSessionStore waptSessions) : AppPageModel
{
    // Pas de déconnexion en GET (évite les déconnexions forcées par lien piégé).
    public IActionResult OnGet() => RedirectToPage("/Profile");

    public async Task<IActionResult> OnPostAsync()
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            audit.Success("logout", User.Identity.Name ?? "?");
            // La session WAPT (mode 4 h compris) ne survit pas à la déconnexion du portail.
            waptSessions.Remove(ActorDn);
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        }
        FlashOk("Vous êtes déconnecté.");
        return RedirectToPage("/Account/Login");
    }
}
