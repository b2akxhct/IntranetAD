using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Pterodactyl;

public sealed record PteroResult(bool Ok, string Message);

/// <summary>
/// Crée ou met à jour le compte Pterodactyl de l'utilisateur connecté.
/// Correctif de sécurité par rapport à l'ancienne version : le compte n'est retrouvé QUE par external_id
/// (= sAMAccountName). L'ancienne recherche de secours par email permettait de prendre le contrôle du
/// compte de quelqu'un d'autre en mettant son adresse dans son propre profil. Les comptes root_admin
/// ne sont jamais modifiés.
/// </summary>
public sealed class PterodactylClient(HttpClient http, IOptions<PterodactylOptions> options, ILogger<PterodactylClient> log)
{
    public bool Enabled => options.Value.Enabled;
    public string? PanelUrl => options.Value.BaseUrl;

    public async Task<PteroResult> SyncAsync(AdUser user, string password, CancellationToken ct)
    {
        if (!Enabled) return new(false, "Pterodactyl n'est pas configuré.");
        if (string.IsNullOrWhiteSpace(user.Mail)) return new(false, "Ajoutez d'abord une adresse email dans « Mon profil ».");
        if (password.Length is < 8 or > 256) return new(false, "Mot de passe Pterodactyl : 8 caractères minimum.");

        var body = new Dictionary<string, object?>
        {
            ["email"] = user.Mail,
            ["username"] = user.Sam.ToLowerInvariant(),
            ["first_name"] = string.IsNullOrWhiteSpace(user.GivenName) ? user.Sam : user.GivenName,
            ["last_name"] = string.IsNullOrWhiteSpace(user.Sn) ? user.Sam : user.Sn,
            ["password"] = password,
            ["language"] = options.Value.DefaultLanguage,
        };

        try
        {
            var existing = await FindByExternalIdAsync(user.Sam, ct);
            if (existing is { } account)
            {
                if (account.RootAdmin)
                    return new(false, "Ce compte Pterodactyl est administrateur : il doit être géré directement dans le panel.");

                var (ok, error) = await SendAsync(HttpMethod.Patch, $"users/{account.Id}", body, ct);
                return ok ? new(true, "Compte Pterodactyl mis à jour.") : new(false, $"Mise à jour refusée par Pterodactyl : {error}");
            }

            if (await EmailInUseAsync(user.Mail, ct))
                return new(false, "Un compte Pterodactyl non lié à votre compte AD utilise déjà cette adresse email. Contactez un administrateur.");

            body["external_id"] = user.Sam;
            var (created, createError) = await SendAsync(HttpMethod.Post, "users", body, ct);
            return created ? new(true, "Compte Pterodactyl créé.") : new(false, $"Création refusée par Pterodactyl : {createError}");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            log.LogError(ex, "Synchronisation Pterodactyl impossible pour {User}", user.Sam);
            return new(false, "Panel Pterodactyl injoignable ou réponse inattendue.");
        }
    }

    private async Task<(long Id, bool RootAdmin)?> FindByExternalIdAsync(string externalId, CancellationToken ct)
    {
        using var resp = await http.GetAsync($"users/external/{Uri.EscapeDataString(externalId)}", ct);
        if (resp.StatusCode == HttpStatusCode.NotFound) return null;
        resp.EnsureSuccessStatusCode();

        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
        var attrs = doc.RootElement.GetProperty("attributes");
        var rootAdmin = attrs.TryGetProperty("root_admin", out var ra) && ra.ValueKind == JsonValueKind.True;
        return (attrs.GetProperty("id").GetInt64(), rootAdmin);
    }

    private async Task<bool> EmailInUseAsync(string email, CancellationToken ct)
    {
        using var resp = await http.GetAsync($"users?filter[email]={Uri.EscapeDataString(email)}", ct);
        resp.EnsureSuccessStatusCode();

        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
        if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array) return false;

        foreach (var item in data.EnumerateArray())
        {
            if (item.TryGetProperty("attributes", out var a)
                && a.TryGetProperty("email", out var e)
                && string.Equals(e.GetString(), email, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private async Task<(bool Ok, string? Error)> SendAsync(HttpMethod method, string path, object body, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, path) { Content = JsonContent.Create(body) };
        using var resp = await http.SendAsync(req, ct);
        if (resp.IsSuccessStatusCode) return (true, null);

        // Ne jamais journaliser le corps de la requête : il contient le mot de passe.
        string? detail = null;
        try
        {
            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            if (doc.RootElement.TryGetProperty("errors", out var errors) && errors.ValueKind == JsonValueKind.Array)
            {
                detail = errors.EnumerateArray()
                    .Select(e => e.TryGetProperty("detail", out var d) ? d.GetString() : null)
                    .FirstOrDefault(d => !string.IsNullOrWhiteSpace(d));
            }
        }
        catch (JsonException)
        {
            // corps non JSON : on se contente du code HTTP
        }

        log.LogWarning("Pterodactyl {Method} {Path} → {Status} {Detail}", method, path, (int)resp.StatusCode, detail);
        return (false, detail ?? $"HTTP {(int)resp.StatusCode}");
    }
}
