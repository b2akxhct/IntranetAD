using System.Text.Json;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Security;

/// <summary>Vérification serveur du jeton hCaptcha (TLS vérifié, contrairement à l'ancienne version).</summary>
public sealed class HCaptchaVerifier(HttpClient http, IOptions<HCaptchaOptions> options, ILogger<HCaptchaVerifier> log)
{
    private const string VerifyUrl = "https://api.hcaptcha.com/siteverify";

    public bool Enabled => options.Value.Enabled;
    public string? SiteKey => options.Value.SiteKey;

    public async Task<bool> VerifyAsync(string? token, string? remoteIp, CancellationToken ct)
    {
        if (!Enabled) return true;
        if (string.IsNullOrWhiteSpace(token) || token.Length > 8192) return false;

        var form = new Dictionary<string, string>
        {
            ["secret"] = options.Value.Secret!,
            ["response"] = token,
            ["sitekey"] = options.Value.SiteKey!,
        };
        if (!string.IsNullOrEmpty(remoteIp)) form["remoteip"] = remoteIp;

        try
        {
            using var resp = await http.PostAsync(VerifyUrl, new FormUrlEncodedContent(form), ct);
            if (!resp.IsSuccessStatusCode)
            {
                log.LogWarning("hCaptcha a répondu {Status}", (int)resp.StatusCode);
                return false;
            }
            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            return doc.RootElement.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.True;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            log.LogError(ex, "Vérification hCaptcha impossible");
            return false;
        }
    }
}
