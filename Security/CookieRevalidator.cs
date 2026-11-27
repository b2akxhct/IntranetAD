using System.Globalization;
using System.Security.Claims;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;

namespace IntranetAD.Security;

/// <summary>
/// Revérifie périodiquement le compte dans l'AD : un compte désactivé, verrouillé, expiré, supprimé,
/// ou réinitialisé avec "changement obligatoire" perd sa session. Les rôles sont rafraîchis.
/// </summary>
public sealed class CookieRevalidator(
    DirectoryService directory,
    UserPrincipalFactory principals,
    IOptions<SecurityOptions> security,
    ILogger<CookieRevalidator> log) : CookieAuthenticationEvents
{
    public override async Task ValidatePrincipal(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal;
        if (principal?.Identity?.IsAuthenticated != true)
        {
            context.RejectPrincipal();
            return;
        }

        _ = long.TryParse(principal.FindFirstValue(AppClaims.ValidatedAt), NumberStyles.Integer, CultureInfo.InvariantCulture, out var ts);
        var age = DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(ts);
        if (age < TimeSpan.FromMinutes(security.Value.RevalidateMinutes)) return;

        AdUser? user;
        try
        {
            user = directory.GetUserByDn(principal.FindFirstValue(AppClaims.Dn))
                   ?? directory.FindUserBySam(principal.Identity.Name); // DN changé (renommage / déplacement)
        }
        catch (DirectoryOperationFailedException ex)
        {
            // Annuaire momentanément indisponible : on ne coupe pas la session, on réessaiera.
            log.LogWarning("Revalidation de {User} impossible : {Message}", principal.Identity.Name, ex.Message);
            return;
        }

        if (user is null || !user.CanSignIn(DateTimeOffset.UtcNow))
        {
            log.LogInformation("Session fermée pour {User} : compte introuvable, désactivé, verrouillé, expiré ou mot de passe à changer.",
                principal.Identity.Name);
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return;
        }

        try
        {
            context.ReplacePrincipal(principals.Create(user));
            context.ShouldRenew = true;
        }
        catch (DirectoryOperationFailedException ex)
        {
            log.LogWarning("Rafraîchissement des rôles de {User} impossible : {Message}", user.Sam, ex.Message);
        }
    }
}
