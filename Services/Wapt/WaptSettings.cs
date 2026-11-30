using IntranetAD.Infrastructure;
using IntranetAD.Services.Data;

namespace IntranetAD.Services.Wapt;

/// <summary>
/// Réglages WAPT modifiables depuis la page Paramètres : adresse du serveur et empreinte de son certificat.
/// Rien de secret : les identifiants WAPT ne sont jamais enregistrés (voir <see cref="WaptSessionStore"/>).
/// Stockés dans la table portal_settings (créée au démarrage par HttpAccessPolicy).
/// </summary>
public sealed class WaptSettings(AppDatabase db)
{
    private const string KeyUrl = "wapt.url";
    private const string KeyThumbprint = "wapt.thumbprint";

    private readonly object _lock = new();
    private bool _loaded;
    private string? _url;
    private string? _thumbprint;

    public string? Url { get { Load(); lock (_lock) return _url; } }
    public string? Thumbprint { get { Load(); lock (_lock) return _thumbprint; } }
    public bool Configured => !string.IsNullOrWhiteSpace(Url);

    /// <summary>Adresse https://hôte[:port] (sans chemin) et empreinte SHA-256 facultative (64 caractères hexadécimaux).</summary>
    public static string? Validate(string? url, string? thumbprint)
    {
        if (!Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || u.AbsolutePath.Trim('/').Length > 0)
            return "Adresse attendue sous la forme https://wapt.exemple.local (sans chemin).";
        if (!string.IsNullOrWhiteSpace(thumbprint) && CertificatePin.Normalize(thumbprint).Length != 64)
            return "Empreinte SHA-256 attendue : 64 caractères hexadécimaux (les « : » sont acceptés).";
        return null;
    }

    public void Save(string? url, string? thumbprint)
    {
        var u = string.IsNullOrWhiteSpace(url) ? null : url.Trim().TrimEnd('/');
        var t = string.IsNullOrWhiteSpace(thumbprint) ? null : CertificatePin.Normalize(thumbprint);
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        foreach (var (k, v) in new[] { (KeyUrl, u), (KeyThumbprint, t) })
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
        lock (_lock) { _url = u; _thumbprint = t; _loaded = true; }
    }

    private void Load()
    {
        lock (_lock) { if (_loaded) return; }
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT key, value FROM portal_settings WHERE key IN ($u, $t)";
        cmd.Parameters.AddWithValue("$u", KeyUrl);
        cmd.Parameters.AddWithValue("$t", KeyThumbprint);
        using var r = cmd.ExecuteReader();
        string? url = null, thumb = null;
        while (r.Read())
        {
            var v = r.IsDBNull(1) ? null : r.GetString(1);
            if (r.GetString(0) == KeyUrl) url = v; else thumb = v;
        }
        lock (_lock) { _url = url; _thumbprint = thumb; _loaded = true; }
    }
}
