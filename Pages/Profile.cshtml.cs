using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages;

public sealed class ProfileModel(
    DirectoryService directory,
    LoginThrottle throttle,
    AuditLog audit,
    PortalClock clock) : AppPageModel
{
    public AdUser? Me { get; private set; }
    public PortalClock Clock => clock;

    public void OnGet()
    {
        try
        {
            Me = directory.GetUserByDn(ActorDn);
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
        }
    }

    public IActionResult OnPostUpdate(string? givenName, string? sn, string? mail, string? telephone, string? website, string? address)
    {
        try
        {
            // Le DN vient de la session : un utilisateur ne peut modifier que son propre compte.
            var me = directory.GetUserByDn(ActorDn) ?? throw new DirectoryOperationFailedException("Compte introuvable.");
            var changes = ProfileChanges.Build(me, new ProfileFields(givenName, sn, mail, telephone, website, address),
                includeAdminFields: false, out var error);

            if (error is not null)
            {
                FlashErr(error);
            }
            else if (changes.Count == 0)
            {
                FlashOk("Aucune modification à enregistrer.");
            }
            else
            {
                directory.UpdateAttributes(me.Dn, changes);
                audit.Success("profile.update", me.Dn, string.Join(",", changes.Keys));
                FlashOk("Profil mis à jour.");
            }
        }
        catch (DirectoryOperationFailedException ex)
        {
            audit.Failure("profile.update", ActorDn, ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }

    public IActionResult OnPostChangePassword(string? currentPassword, string? newPassword, string? confirmPassword)
    {
        var sam = User.Identity?.Name ?? "";
        if (throttle.GetRemainingBlock("pwchange", sam, ClientIp) is not null)
        {
            FlashErr("Trop de tentatives. Réessayez plus tard.");
            return RedirectToPage();
        }
        if (string.IsNullOrEmpty(currentPassword) || string.IsNullOrEmpty(newPassword))
        {
            FlashErr("Tous les champs sont requis.");
            return RedirectToPage();
        }
        if (newPassword != confirmPassword)
        {
            FlashErr("La confirmation ne correspond pas au nouveau mot de passe.");
            return RedirectToPage();
        }

        try
        {
            directory.ChangeOwnPassword(ActorDn, currentPassword, newPassword);
            throttle.Reset("pwchange", sam, ClientIp);
            audit.Success("password.change", ActorDn);
            FlashOk("Mot de passe changé.");
        }
        catch (DirectoryOperationFailedException ex)
        {
            throttle.RegisterFailure("pwchange", sam, ClientIp);
            audit.Failure("password.change", ActorDn, ex.Message);
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }
}
