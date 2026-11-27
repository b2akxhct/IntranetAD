namespace IntranetAD.Security;

/// <summary>
/// En-têtes de sécurité sur toutes les réponses. La CSP n'autorise AUCUN script ni style inline :
/// tout le JavaScript est dans wwwroot/js/site.js.
/// </summary>
public sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    private const string HCaptcha = "https://hcaptcha.com https://*.hcaptcha.com";

    private static readonly string Csp = string.Join("; ",
        "default-src 'self'",
        $"script-src 'self' {HCaptcha}",
        $"frame-src {HCaptcha}",
        $"style-src 'self' {HCaptcha}",
        $"connect-src 'self' {HCaptcha}",
        "img-src 'self' data: https:",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'");

    public Task InvokeAsync(HttpContext context)
    {
        var h = context.Response.Headers;
        h["Content-Security-Policy"] = Csp;
        h["X-Content-Type-Options"] = "nosniff";
        h["X-Frame-Options"] = "DENY";
        h["Referrer-Policy"] = "no-referrer";
        h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=(), usb=()";
        h["Cross-Origin-Opener-Policy"] = "same-origin";
        return next(context);
    }
}
