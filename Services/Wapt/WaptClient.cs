using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using IntranetAD.Infrastructure;

namespace IntranetAD.Services.Wapt;

public sealed class WaptException(string message, bool sessionEnded = false, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>La session WAPT n'est plus valable : il faut se reconnecter.</summary>
    public bool SessionEnded { get; } = sessionEnded;
}

/// <summary>Poste géré par WAPT (colonnes de /api/v3/hosts).</summary>
public sealed record WaptHost(
    string Uuid,
    string Name,
    string? Fqdn,
    string Status,
    DateTimeOffset? LastSeen,
    string? LastUser,
    IReadOnlyList<string> ConnectedUsers,
    string? AdOu,
    string? Os,
    string? Ip,
    string? Reachable,
    string? WaptVersion,
    string? Description)
{
    public bool HasErrors => Status.Contains("ERROR", StringComparison.OrdinalIgnoreCase);
    public bool NeedsUpgrade => Status.Contains("UPGRADE", StringComparison.OrdinalIgnoreCase) || Status.Contains("NEED", StringComparison.OrdinalIgnoreCase);

    public string PillClass => HasErrors ? "err" : NeedsUpgrade ? "warn" : Status.Equals("OK", StringComparison.OrdinalIgnoreCase) ? "ok" : "";
}

/// <summary>Paquet installé sur un poste (host_data?field=installed_packages).</summary>
public sealed record WaptPackage(string Package, string? Name, string? Version, string Status, string? InstallDate, string? Maturity)
{
    public string PillClass => Status.ToUpperInvariant() switch
    {
        "OK" => "ok",
        "ERROR" => "err",
        "" => "",
        _ => "warn",
    };
}

/// <summary>
/// Session WAPT d'un administrateur du portail, gardée EN MÉMOIRE uniquement :
/// certificat client temporaire (clé générée par le portail) + cookie de session. Le mot de passe n'est jamais gardé.
/// </summary>
public sealed class WaptSession : IDisposable
{
    public static readonly TimeSpan ShortLifetime = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan LongLifetime = TimeSpan.FromHours(4);

    internal WaptSession(string waptUser, bool longMode, HttpClient http, X509Certificate2 certificate)
    {
        WaptUser = waptUser;
        LongMode = longMode;
        Http = http;
        Certificate = certificate;
        LoggedAt = DateTimeOffset.UtcNow;
        ExpiresAt = LoggedAt + (longMode ? LongLifetime : ShortLifetime);
    }

    public string WaptUser { get; }
    public bool LongMode { get; }
    public DateTimeOffset LoggedAt { get; }
    public DateTimeOffset ExpiresAt { get; private set; }
    internal HttpClient Http { get; }
    internal X509Certificate2 Certificate { get; }

    /// <summary>Sujet et fin de validité du certificat client temporaire (affichage, sans la clé).</summary>
    public string CertificateSubject => Certificate.Subject;
    public bool CertificateHasKey => Certificate.HasPrivateKey;
    public DateTime CertificateNotAfter => Certificate.NotAfter;
    internal (DateTimeOffset At, IReadOnlyList<WaptHost> Hosts)? HostsCache { get; set; }

    public bool Expired => DateTimeOffset.UtcNow >= ExpiresAt;

    /// <summary>Mode court : 30 minutes d'inactivité. Mode 4 h : durée fixe, sans prolongation.</summary>
    internal void Touch()
    {
        if (!LongMode) ExpiresAt = DateTimeOffset.UtcNow + ShortLifetime;
    }

    public void Dispose()
    {
        Http.Dispose();
        // Supprime aussi la clé privée temporaire du magasin de clés (import PKCS#12 non persistant).
        Certificate.Dispose();
    }
}

/// <summary>Sessions WAPT par compte du portail (clé : DN AD). Nettoyage des sessions expirées toutes les 5 minutes.</summary>
public sealed class WaptSessionStore : IDisposable
{
    private readonly ConcurrentDictionary<string, WaptSession> _sessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly Timer _cleanup;

    public WaptSessionStore()
    {
        _cleanup = new Timer(_ => Purge(), null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));
    }

    public WaptSession? Get(string? userDn)
    {
        if (string.IsNullOrWhiteSpace(userDn) || !_sessions.TryGetValue(userDn, out var s)) return null;
        if (!s.Expired) return s;
        Remove(userDn);
        return null;
    }

    public void Set(string userDn, WaptSession session)
    {
        if (_sessions.TryRemove(userDn, out var old)) old.Dispose();
        _sessions[userDn] = session;
    }

    public WaptSession? Remove(string? userDn)
    {
        if (string.IsNullOrWhiteSpace(userDn) || !_sessions.TryRemove(userDn, out var s)) return null;
        s.Dispose();
        return s;
    }

    private void Purge()
    {
        foreach (var (dn, s) in _sessions)
        {
            if (s.Expired) Remove(dn);
        }
    }

    public void Dispose()
    {
        _cleanup.Dispose();
        foreach (var dn in _sessions.Keys) Remove(dn);
    }
}

/// <summary>
/// Client de l'API du serveur WAPT 2.7 (relevé dans le code du serveur, lecture seule) :
/// - POST /api/v3/login {user, password, client_csr} : le serveur signe la demande de certificat (CN = utilisateur)
///   et pose le cookie « session » ;
/// - nginx exige ensuite ce certificat client sur toute l'API ;
/// - GET /api/v3/hosts, /api/v3/host_data : enveloppe {success, msg, result}.
/// Le portail ne fait QUE lire : aucun déploiement, aucune action sur les postes.
/// </summary>
public sealed class WaptClient(WaptSettings settings, ILogger<WaptClient> log)
{
    private const string HostColumns =
        "computer_name,computer_fqdn,host_status,last_seen_on,last_logged_on_user,connected_users,computer_ad_ou,os_name,os_version,reachable,wapt_version,description";

    /// <summary>Test sans identifiants : /api/v3/ping (accessible sans certificat client).</summary>
    public async Task<string> PingAsync(CancellationToken ct)
    {
        using var http = CreateHttp(null, null);
        try
        {
            using var resp = await http.GetAsync("api/v3/ping", ct);
            return resp.IsSuccessStatusCode
                ? $"WAPT répond (HTTP {(int)resp.StatusCode}), certificat du serveur accepté."
                : throw new WaptException($"WAPT répond, mais avec une erreur (HTTP {(int)resp.StatusCode}).");
        }
        catch (HttpRequestException ex)
        {
            throw Unreachable(ex);
        }
    }

    public async Task<WaptSession> LoginAsync(string user, string password, bool longMode, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrEmpty(password))
            throw new WaptException("Identifiant et mot de passe WAPT requis.");
        user = user.Trim();

        // 1. Clé et demande de certificat générées ici : la clé privée ne quitte jamais le portail.
        using var rsa = RSA.Create(2048);
        var dn = new X500DistinguishedNameBuilder();
        dn.AddCommonName(user);
        var csr = new CertificateRequest(dn.Build(), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSigningRequestPem();

        // 2. Connexion (route accessible sans certificat client). Le cookie « session » est gardé.
        var cookies = new CookieContainer();
        JsonElement result;
        using (var http = CreateHttp(cookies, null))
        {
            var body = JsonSerializer.Serialize(new Dictionary<string, object> { ["user"] = user, ["password"] = password, ["client_csr"] = csr });
            try
            {
                using var resp = await http.PostAsync("api/v3/login", new StringContent(body, Encoding.UTF8, "application/json"), ct);
                var text = await resp.Content.ReadAsStringAsync(ct);
                if (resp.StatusCode == HttpStatusCode.Unauthorized)
                    throw new WaptException("Identifiants WAPT refusés.");
                result = Envelope(text, (int)resp.StatusCode);
            }
            catch (HttpRequestException ex)
            {
                throw Unreachable(ex);
            }
        }

        // 3. Certificat signé (premier bloc PEM) + clé générée ci-dessus.
        var pem = result.TryGetProperty("client_certificate", out var cc) && cc.ValueKind == JsonValueKind.String ? cc.GetString() : null;
        var der = FirstPemCertificate(pem)
            ?? throw new WaptException("WAPT n'a pas signé de certificat client (version du serveur différente ?).");
        X509Certificate2 clientCert;
        using (var signed = X509CertificateLoader.LoadCertificate(der))
        using (var withKey = signed.CopyWithPrivateKey(rsa))
        {
            clientCert = UsableForTls(withKey);
        }

        // 4. Client des requêtes suivantes : certificat client + même cookie.
        var session = new WaptSession(user, longMode, CreateHttp(cookies, clientCert), clientCert);
        log.LogInformation("WAPT : session ouverte pour {User} (certificat client valable jusqu'au {Until:u}).", user, clientCert.NotAfter);
        return session;
    }

    public async Task<IReadOnlyList<WaptHost>> GetHostsAsync(WaptSession s, CancellationToken ct, bool fresh = false)
    {
        if (!fresh && s.HostsCache is { } c && DateTimeOffset.UtcNow - c.At < TimeSpan.FromSeconds(60)) return c.Hosts;
        var data = await GetAsync(s, $"api/v3/hosts?columns={HostColumns}&limit=5000", ct);
        var hosts = data.ValueKind == JsonValueKind.Array
            ? data.EnumerateArray().Select(MapHost).OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase).ToList()
            : [];
        s.HostsCache = (DateTimeOffset.UtcNow, hosts);
        return hosts;
    }

    public async Task<IReadOnlyList<WaptPackage>> GetPackagesAsync(WaptSession s, string uuid, CancellationToken ct)
    {
        var data = await GetAsync(s,
            $"api/v3/host_data?uuid={Uri.EscapeDataString(uuid)}&field=installed_packages&columns=package,name,version,install_status,install_date,maturity", ct);
        if (data.ValueKind != JsonValueKind.Array) return [];
        return data.EnumerateArray()
            .Select(p => new WaptPackage(Str(p, "package") ?? "?", Str(p, "name"), Str(p, "version"),
                Str(p, "install_status") ?? "", Str(p, "install_date"), Str(p, "maturity")))
            .OrderBy(p => p.Status == "OK" ? 1 : 0).ThenBy(p => p.Package, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>Déconnexion côté WAPT (au mieux). Le certificat temporaire est détruit avec la session.</summary>
    public async Task LogoutAsync(WaptSession s)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var _ = await s.Http.GetAsync("api/v3/logout", cts.Token);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            log.LogDebug(ex, "WAPT : déconnexion non transmise au serveur");
        }
    }

    // ------------------------------------------------------------------ Interne

    private async Task<JsonElement> GetAsync(WaptSession s, string path, CancellationToken ct)
    {
        try
        {
            using var resp = await s.Http.GetAsync(path, ct);
            var text = await resp.Content.ReadAsStringAsync(ct);
            switch ((int)resp.StatusCode)
            {
                case 401 when text.Contains("ssl auth", StringComparison.OrdinalIgnoreCase):
                case 403 when text.Contains("client authentication", StringComparison.OrdinalIgnoreCase):
                    throw new WaptException("Certificat client refusé par WAPT : reconnectez-vous.", sessionEnded: true);
                case 401:
                    throw new WaptException("Session WAPT expirée : reconnectez-vous.", sessionEnded: true);
                case 403:
                    throw new WaptException("Ce compte WAPT n'a pas le droit de consultation (ACL « view » ou « admin »).");
            }
            s.Touch();
            return Envelope(text, (int)resp.StatusCode);
        }
        catch (HttpRequestException ex)
        {
            throw Unreachable(ex);
        }
    }

    /// <summary>Enveloppe WAPT : {success, msg, result}.</summary>
    private static JsonElement Envelope(string text, int status)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var ok = root.TryGetProperty("success", out var sx) && sx.ValueKind == JsonValueKind.True;
            if (!ok)
            {
                var msg = root.TryGetProperty("msg", out var m) && m.ValueKind == JsonValueKind.String ? m.GetString() : null;
                throw new WaptException($"WAPT : {msg ?? $"erreur (HTTP {status})"}.");
            }
            return root.TryGetProperty("result", out var r) ? r.Clone() : default;
        }
        catch (JsonException)
        {
            throw new WaptException($"Réponse inattendue de WAPT (HTTP {status}).");
        }
    }

    private HttpClient CreateHttp(CookieContainer? cookies, X509Certificate2? clientCert)
    {
        var url = settings.Url ?? throw new WaptException("WAPT n'est pas configuré : voir Administration → Paramètres.");
        var thumbprint = settings.Thumbprint;
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = cookies is not null,
            CookieContainer = cookies ?? new CookieContainer(),
            ClientCertificateOptions = ClientCertificateOption.Manual,
            // Certificat auto-signé par défaut sur WAPT : épinglage par empreinte SHA-256 (page Paramètres).
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                errors == SslPolicyErrors.None
                || (cert is not null && !string.IsNullOrWhiteSpace(thumbprint) && CertificatePin.Matches(cert, thumbprint)),
        };
        if (clientCert is not null) handler.ClientCertificates.Add(clientCert);
        return new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = new Uri(url.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(20),
        };
    }

    /// <summary>
    /// Sous Windows, SChannel refuse une clé « éphémère » pour l'authentification TLS du client : on repasse par
    /// un PKCS#12 importé sans persistance. La clé est supprimée du magasin quand le certificat est libéré.
    /// </summary>
    private static X509Certificate2 UsableForTls(X509Certificate2 withKey)
    {
        if (!OperatingSystem.IsWindows()) return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
        var password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        var pfx = withKey.Export(X509ContentType.Pkcs12, password);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.UserKeySet);
        }
        catch (CryptographicException)
        {
            // Pool IIS sans profil utilisateur chargé : magasin de clés de la machine.
            return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.MachineKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }

    private static byte[]? FirstPemCertificate(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem)) return null;
        const string begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----";
        var i = pem.IndexOf(begin, StringComparison.Ordinal);
        var j = i < 0 ? -1 : pem.IndexOf(end, i, StringComparison.Ordinal);
        if (i < 0 || j < 0) return null;
        try { return Convert.FromBase64String(pem[(i + begin.Length)..j].Replace("\r", "").Replace("\n", "").Trim()); }
        catch (FormatException) { return null; }
    }

    private static WaptException Unreachable(HttpRequestException ex) =>
        new(ex.HttpRequestError == HttpRequestError.SecureConnectionError
                ? "Connexion TLS à WAPT refusée : vérifiez l'empreinte du certificat dans Paramètres."
                : "WAPT est injoignable pour le moment.", inner: ex);

    private static WaptHost MapHost(JsonElement h)
    {
        var users = h.TryGetProperty("connected_users", out var cu) && cu.ValueKind == JsonValueKind.Array
            ? cu.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString() ?? "" : x.GetRawText()).Where(x => x.Length > 0).ToList()
            : [];
        var os = string.Join(" ", new[] { Str(h, "os_name"), Str(h, "os_version") }.Where(x => !string.IsNullOrWhiteSpace(x)));
        var fqdn = Str(h, "computer_fqdn");
        return new WaptHost(
            Str(h, "uuid") ?? "",
            Str(h, "computer_name") ?? fqdn?.Split('.')[0] ?? "?",
            fqdn,
            Str(h, "host_status") ?? "",
            DateTimeOffset.TryParse(Str(h, "last_seen_on"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var seen) ? seen : null,
            Str(h, "last_logged_on_user"),
            users,
            Str(h, "computer_ad_ou"),
            os.Length > 0 ? os : null,
            Str(h, "main_ip"),
            Str(h, "reachable"),
            Str(h, "wapt_version"),
            Str(h, "description"));
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v)
            ? v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => v.GetRawText(),
                _ => null,
            }
            : null;
}
