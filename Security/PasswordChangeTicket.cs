using System.Security.Cryptography;
using IntranetAD.Options;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;

namespace IntranetAD.Security;

/// <summary>
/// Quand l'AD exige un changement de mot de passe (773/532), l'utilisateur ne peut pas ouvrir de session.
/// On lui remet un ticket chiffré, valable 10 minutes, qui donne accès UNIQUEMENT à la page de changement.
/// </summary>
public sealed class PasswordChangeTicket(IDataProtectionProvider provider)
{
    private const string CookieName = "IntranetAD.PwdChange";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private readonly ITimeLimitedDataProtector _protector =
        provider.CreateProtector("IntranetAD.PasswordChangeTicket.v1").ToTimeLimitedDataProtector();

    public void Issue(HttpContext context, string sam) =>
        context.Response.Cookies.Append(CookieName, _protector.Protect(sam, Lifetime), Options(context));

    public string? Read(HttpContext context)
    {
        if (!context.Request.Cookies.TryGetValue(CookieName, out var value) || string.IsNullOrEmpty(value)) return null;
        try
        {
            return _protector.Unprotect(value);
        }
        catch (CryptographicException)
        {
            return null; // expiré ou falsifié
        }
    }

    public void Clear(HttpContext context) => context.Response.Cookies.Delete(CookieName, Options(context));

    private CookieOptions Options(HttpContext context) => new()
    {
        HttpOnly = true,
        Secure = context.Request.IsHttps,
        SameSite = SameSiteMode.Strict,
        Path = "/Account",
        MaxAge = Lifetime,
        IsEssential = true,
    };
}
