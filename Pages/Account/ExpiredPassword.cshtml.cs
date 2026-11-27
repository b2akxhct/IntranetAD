using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Account;

/// <summary>
/// Changement de mot de passe imposé par l'AD (pas de session ouverte).
/// Accessible uniquement avec le ticket chiffré émis par la page de connexion.
/// </summary>
public sealed class ExpiredPasswordModel(
    DirectoryService directory,
    PasswordChangeTicket tickets,
    LoginThrottle throttle,
    AuditLog audit) : AppPageModel
{
    public string Sam { get; private set; } = "";
    public string? Error { get; private set; }

    public IActionResult OnGet()
    {
        var sam = tickets.Read(HttpContext);
        if (sam is null) return Expired();
        Sam = sam;
        return Page();
    }

    public IActionResult OnPost(string? currentPassword, string? newPassword, string? confirmPassword)
    {
        var sam = tickets.Read(HttpContext);
        if (sam is null) return Expired();
        Sam = sam;

        if (throttle.GetRemainingBlock("pwchange", sam, ClientIp) is not null)
        {
            Error = "Trop de tentatives. Réessayez plus tard.";
            return Page();
        }
        if (string.IsNullOrEmpty(currentPassword) || string.IsNullOrEmpty(newPassword))
        {
            Error = "Tous les champs sont requis.";
            return Page();
        }
        if (newPassword != confirmPassword)
        {
            Error = "La confirmation ne correspond pas au nouveau mot de passe.";
            return Page();
        }

        try
        {
            var user = directory.FindUserBySam(sam);
            if (user is null) return Expired();

            directory.ChangeOwnPassword(user.Dn, currentPassword, newPassword);
            tickets.Clear(HttpContext);
            throttle.Reset("pwchange", sam, ClientIp);
            audit.Success("password.change-expired", user.Sam);
            FlashOk("Mot de passe changé. Vous pouvez vous connecter.");
            return RedirectToPage("/Account/Login");
        }
        catch (DirectoryOperationFailedException ex)
        {
            throttle.RegisterFailure("pwchange", sam, ClientIp);
            audit.Failure("password.change-expired", sam, ex.Message);
            Error = ex.Message;
            return Page();
        }
    }

    private IActionResult Expired()
    {
        FlashErr("Demande expirée : reconnectez-vous pour changer votre mot de passe.");
        return RedirectToPage("/Account/Login");
    }
}
