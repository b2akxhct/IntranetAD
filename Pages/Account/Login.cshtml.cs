using System.ComponentModel.DataAnnotations;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Account;

public sealed class LoginModel(
    DirectoryService directory,
    UserPrincipalFactory principals,
    LoginThrottle throttle,
    HCaptchaVerifier captcha,
    PasswordChangeTicket tickets,
    AuditLog audit,
    HttpAccessPolicy httpAccess) : AppPageModel
{
    public sealed class InputModel
    {
        [Required, StringLength(256)]
        public string Username { get; set; } = "";

        [Required, StringLength(512), DataType(DataType.Password)]
        public string Password { get; set; } = "";
    }

    [BindProperty] public InputModel Input { get; set; } = new();

    public string? ReturnUrl { get; private set; }
    public string? Error { get; private set; }
    public string? HCaptchaSiteKey => captcha.Enabled ? captcha.SiteKey : null;

    /// <summary>
    /// Accès en HTTP depuis une autre machine alors que Security:RequireHttps=true : le navigateur refuserait
    /// le cookie de session (marqué Secure) et l'utilisateur reviendrait sans cesse à cette page.
    /// </summary>
    public bool InsecureTransport => httpAccess.Blocks(HttpContext);

    public IActionResult OnGet(string? returnUrl)
    {
        if (User.Identity?.IsAuthenticated == true) return LocalRedirect(SafeReturnUrl(returnUrl));
        ReturnUrl = returnUrl;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string? returnUrl, CancellationToken ct)
    {
        ReturnUrl = returnUrl;
        if (!ModelState.IsValid)
        {
            Error = "Identifiant et mot de passe requis.";
            return Page();
        }

        if (InsecureTransport)
        {
            Error = "Connexion impossible en HTTP : ouvrez le portail par son adresse HTTPS.";
            return Page();
        }

        var login = directory.NormalizeLogin(Input.Username);
        var ip = ClientIp;

        if (throttle.GetRemainingBlock("login", login, ip) is { } wait)
        {
            audit.Failure("login", login, "bloqué (trop de tentatives)");
            Error = $"Trop de tentatives. Réessayez dans environ {Math.Max(1, (int)Math.Ceiling(wait.TotalMinutes))} min.";
            return Page();
        }

        if (!await captcha.VerifyAsync(Request.Form["h-captcha-response"], ip, ct))
        {
            Error = "Vérification anti-robot échouée, réessayez.";
            return Page();
        }

        try
        {
            var result = directory.Authenticate(login, Input.Password);
            switch (result.Status)
            {
                case AuthStatus.Success:
                    throttle.Reset("login", login, ip);
                    await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
                        principals.Create(result.User!),
                        new AuthenticationProperties { IsPersistent = false });
                    audit.Success("login", result.User!.Sam);
                    return LocalRedirect(SafeReturnUrl(returnUrl));

                case AuthStatus.PasswordChangeRequired:
                    throttle.Reset("login", login, ip);
                    tickets.Issue(HttpContext, result.User!.Sam);
                    audit.Success("login.password-change-required", result.User.Sam);
                    FlashErr("Votre mot de passe a expiré ou doit être changé avant de continuer.");
                    return RedirectToPage("/Account/ExpiredPassword");

                default:
                    throttle.RegisterFailure("login", login, ip);
                    audit.Failure("login", login, "identifiants refusés");
                    Error = "Identifiant ou mot de passe incorrect.";
                    return Page();
            }
        }
        catch (DirectoryOperationFailedException)
        {
            Error = "Annuaire indisponible pour le moment, réessayez plus tard.";
            return Page();
        }
    }

    private string SafeReturnUrl(string? returnUrl) =>
        !string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl) ? returnUrl : Url.Page("/Profile")!;
}
