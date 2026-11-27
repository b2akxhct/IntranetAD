using IntranetAD.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Account;

public sealed class LogoutModel(AuditLog audit) : AppPageModel
{
    // Pas de déconnexion en GET (évite les déconnexions forcées par lien piégé).
    public IActionResult OnGet() => RedirectToPage("/Profile");

    public async Task<IActionResult> OnPostAsync()
    {
        if (User.Identity?.IsAuthenticated == true)
        {
            audit.Success("logout", User.Identity.Name ?? "?");
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        }
        FlashOk("Vous êtes déconnecté.");
        return RedirectToPage("/Account/Login");
    }
}
