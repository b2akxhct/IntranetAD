using System.Globalization;
using System.Net;
using IntranetAD.Options;
using IntranetAD.Services.Data;
using Microsoft.Extensions.Options;

namespace IntranetAD.Security;

/// <summary>
/// Accès en HTTP (sans chiffrement) depuis une autre machine que le serveur.
/// - Security:RequireHttps=false (fichier) : toujours autorisé (développement).
/// - Security:RequireHttps=true (production) : interdit, sauf autorisation TEMPORAIRE donnée depuis la page
///   « Paramètres » ; elle expire seule au bout de la durée choisie.
/// http://localhost sur le serveur reste toujours autorisé : c'est l'accès de secours.
/// La valeur est gardée en mémoire et persistée en base (elle survit à un redémarrage du pool).
/// </summary>
public sealed class HttpAccessPolicy
{
    public static readonly TimeSpan MaxDuration = TimeSpan.FromHours(72);

    private const string KeyUntil = "http.allowed_until";
    private const string KeyBy = "http.allowed_by";

    private readonly AppDatabase _db;
    private readonly bool _requireHttps;
    private readonly object _lock = new();
    private DateTimeOffset? _allowedUntil;
    private string? _allowedBy;

    public HttpAccessPolicy(AppDatabase db, IOptions<SecurityOptions> security)
    {
        _db = db;
        _requireHttps = security.Value.RequireHttps;
    }

    /// <summary>Réglage du fichier de configuration (comportement par défaut).</summary>
    public bool ConfigRequiresHttps => _requireHttps;

    public DateTimeOffset? AllowedUntil { get { lock (_lock) return _allowedUntil; } }
    public string? AllowedBy { get { lock (_lock) return _allowedBy; } }

    /// <summary>Autorisation temporaire en cours (production uniquement).</summary>
    public bool TemporaryAllowanceActive => _requireHttps && AllowedUntil is { } u && u > DateTimeOffset.UtcNow;

    public bool HttpAllowed => !_requireHttps || TemporaryAllowanceActive;

    /// <summary>Requête en clair, venue d'une autre machine que le serveur.</summary>
    public static bool IsInsecureRemote(HttpContext ctx) =>
        !ctx.Request.IsHttps && !(ctx.Connection.RemoteIpAddress is { } ip && IPAddress.IsLoopback(ip));

    /// <summary>Cette requête doit-elle être refusée ?</summary>
    public bool Blocks(HttpContext ctx) => IsInsecureRemote(ctx) && !HttpAllowed;

    public void Load()
    {
        using var c = _db.Open();
        AppDatabase.Exec(c, """
            CREATE TABLE IF NOT EXISTS portal_settings (
              key TEXT PRIMARY KEY,
              value TEXT NULL,
              updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """);

        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT key, value FROM portal_settings WHERE key IN ($u, $b)";
        cmd.Parameters.AddWithValue("$u", KeyUntil);
        cmd.Parameters.AddWithValue("$b", KeyBy);
        using var r = cmd.ExecuteReader();
        lock (_lock)
        {
            while (r.Read())
            {
                var value = r.IsDBNull(1) ? null : r.GetString(1);
                if (r.GetString(0) == KeyUntil)
                    _allowedUntil = DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;
                else
                    _allowedBy = value;
            }
        }
    }

    public void Allow(TimeSpan duration, string actor)
    {
        if (duration <= TimeSpan.Zero || duration > MaxDuration)
            throw new ArgumentOutOfRangeException(nameof(duration), "Durée entre 1 minute et 72 heures.");
        var until = DateTimeOffset.UtcNow + duration;
        Save(until, actor);
    }

    public void Revoke(string actor) => Save(null, actor);

    private void Save(DateTimeOffset? until, string actor)
    {
        using var c = _db.Open();
        using var tx = c.BeginTransaction();
        foreach (var (k, v) in new[] { (KeyUntil, until?.UtcDateTime.ToString("o", CultureInfo.InvariantCulture)), (KeyBy, actor) })
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO portal_settings (key, value, updated_at) VALUES ($k, $v, datetime('now'))
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """;
            cmd.Parameters.AddWithValue("$k", k);
            cmd.Parameters.AddWithValue("$v", (object?)v ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
        lock (_lock)
        {
            _allowedUntil = until;
            _allowedBy = actor;
        }
    }
}

/// <summary>
/// Applique la politique HTTP à chaque requête :
/// - session ouverte en HTTP alors que ce n'est plus autorisé → déconnexion et retour à la page de connexion ;
/// - envoi de formulaire (mot de passe…) en HTTP non autorisé → refusé, retour à la page de connexion.
/// Les pages en lecture (GET) restent affichées : la page de connexion explique quoi faire.
/// </summary>
public sealed class HttpAccessMiddleware(RequestDelegate next, HttpAccessPolicy policy)
{
    public async Task InvokeAsync(HttpContext ctx)
    {
        if (policy.Blocks(ctx) && !ctx.Request.Path.StartsWithSegments("/health"))
        {
            if (ctx.User.Identity?.IsAuthenticated == true)
            {
                await Microsoft.AspNetCore.Authentication.AuthenticationHttpContextExtensions.SignOutAsync(
                    ctx, Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationDefaults.AuthenticationScheme);
                ctx.Response.Redirect("/Account/Login");
                return;
            }
            if (HttpMethods.IsPost(ctx.Request.Method))
            {
                ctx.Response.StatusCode = StatusCodes.Status303SeeOther;
                ctx.Response.Headers.Location = "/Account/Login";
                return;
            }
        }
        await next(ctx);
    }
}
