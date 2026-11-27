using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Vpn;

/// <summary>
/// Client de l'API REST de WGDashboard (écrit d'après le code source v4.3.4).
/// Authentification : en-tête wg-dashboard-apikey. Réponses : { status, message, data }.
/// </summary>
public sealed partial class WgDashboardClient(HttpClient http, IOptions<WireGuardOptions> options, ILogger<WgDashboardClient> log)
{
    public const string ApiKeyHeader = "wg-dashboard-apikey";

    public bool Enabled => options.Value.Enabled;

    // ------------------------------------------------------------------ Interfaces

    public async Task<IReadOnlyList<WgConfiguration>> GetConfigurationsAsync(CancellationToken ct)
    {
        var data = await SendAsync(HttpMethod.Get, "api/getWireguardConfigurations", null, ct);
        var list = new List<WgConfiguration>();
        if (data.ValueKind != JsonValueKind.Array) return list;

        foreach (var c in data.EnumerateArray())
        {
            var name = Str(c, "Name");
            if (!IsAllowed(name)) continue;
            var usage = c.TryGetProperty("DataUsage", out var du) ? Num(du, "Total") : 0;
            list.Add(new WgConfiguration(
                name,
                Bool(c, "Status"),
                Str(c, "Address"),
                Str(c, "ListenPort"),
                (int)Num(c, "ConnectedPeers"),
                (int)Num(c, "TotalPeers"),
                usage,
                Str(c, "Protocol")));
        }
        return list.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Peers actifs et désactivés (restricted) d'une interface.</summary>
    public async Task<IReadOnlyList<WgPeer>> GetPeersAsync(string configuration, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        var data = await SendAsync(HttpMethod.Get,
            $"api/getWireguardConfigurationInfo?configurationName={Uri.EscapeDataString(configuration)}", null, ct);

        var peers = new List<WgPeer>();
        if (data.TryGetProperty("configurationPeers", out var active) && active.ValueKind == JsonValueKind.Array)
            peers.AddRange(active.EnumerateArray().Select(p => MapPeer(configuration, p, restricted: false)));
        if (data.TryGetProperty("configurationRestrictedPeers", out var restricted) && restricted.ValueKind == JsonValueKind.Array)
            peers.AddRange(restricted.EnumerateArray().Select(p => MapPeer(configuration, p, restricted: true)));
        return peers;
    }

    /// <summary>Allume ou éteint l'interface. Retourne le nouvel état.</summary>
    public async Task<bool> ToggleConfigurationAsync(string configuration, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        var data = await SendAsync(HttpMethod.Get,
            $"api/toggleWireguardConfiguration?configurationName={Uri.EscapeDataString(configuration)}", null, ct);
        return data.ValueKind == JsonValueKind.True;
    }

    // ------------------------------------------------------------------ Peers

    public async Task<WgPeer> AddPeerAsync(string configuration, WgNewPeer p, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        // N'envoyer que les champs renseignés : WGDashboard applique ses valeurs par défaut pour les autres.
        var body = new Dictionary<string, object?>
        {
            ["name"] = p.Name,
            ["allowed_ips"] = string.IsNullOrWhiteSpace(p.Address) ? Array.Empty<string>() : new[] { p.Address.Trim() },
            ["allowed_ips_validation"] = true,
            ["preshared_key"] = p.PresharedKey ? NewPresharedKey() : "",
            ["notes"] = p.Notes ?? "",
        };
        if (!string.IsNullOrWhiteSpace(p.Dns)) body["DNS"] = p.Dns.Trim();
        if (!string.IsNullOrWhiteSpace(p.EndpointAllowedIp)) body["endpoint_allowed_ip"] = p.EndpointAllowedIp.Trim();
        if (p.Mtu is { } mtu) body["mtu"] = mtu;
        if (p.Keepalive is { } ka) body["keepalive"] = ka;

        var data = await SendAsync(HttpMethod.Post, $"api/addPeers/{Path(configuration)}", body, ct);
        if (data.ValueKind != JsonValueKind.Array || data.GetArrayLength() == 0)
            throw new WgDashboardException("WGDashboard n'a renvoyé aucun peer créé.");
        return MapPeer(configuration, data[0], restricted: false);
    }

    public Task RestrictAsync(string configuration, IEnumerable<string> peerIds, CancellationToken ct) =>
        PeersAction("restrictPeers", configuration, peerIds, ct);

    public Task AllowAsync(string configuration, IEnumerable<string> peerIds, CancellationToken ct) =>
        PeersAction("allowAccessPeers", configuration, peerIds, ct);

    /// <summary>Supprime des peers ACTIFS (WGDashboard ne sait pas supprimer un peer désactivé).</summary>
    public Task DeleteAsync(string configuration, IEnumerable<string> peerIds, CancellationToken ct) =>
        PeersAction("deletePeers", configuration, peerIds, ct);

    public async Task UpdatePeerAsync(WgPeer current, WgPeerSettings s, CancellationToken ct)
    {
        EnsureAllowed(current.Configuration);
        var body = new Dictionary<string, object?>
        {
            ["id"] = current.Id,
            ["name"] = s.Name,
            ["private_key"] = current.PrivateKey,
            ["preshared_key"] = current.PresharedKey,
            ["DNS"] = s.Dns,
            ["allowed_ip"] = s.AllowedIp,
            ["endpoint_allowed_ip"] = s.EndpointAllowedIp,
            ["mtu"] = s.Mtu,
            ["keepalive"] = s.Keepalive,
            ["notes"] = s.Notes,
        };
        await SendAsync(HttpMethod.Post, $"api/updatePeerSettings/{Path(current.Configuration)}", body, ct);
    }

    public async Task ResetDataUsageAsync(string configuration, string peerId, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        await SendAsync(HttpMethod.Post, $"api/resetPeerData/{Path(configuration)}",
            new Dictionary<string, object?> { ["id"] = peerId, ["type"] = "total" }, ct);
    }

    /// <summary>Fichier .conf du peer (contient sa clé privée : ne jamais le journaliser ni le stocker).</summary>
    public async Task<WgConfigFile> DownloadAsync(string configuration, string peerId, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        var data = await SendAsync(HttpMethod.Get,
            $"api/downloadPeer/{Path(configuration)}?id={Uri.EscapeDataString(peerId)}", null, ct);
        var name = Str(data, "fileName");
        return new WgConfigFile(string.IsNullOrWhiteSpace(name) ? "wireguard" : name, Str(data, "file"));
    }

    // ------------------------------------------------------------------ Tâches planifiées

    /// <param name="field">date | total_data | total_receive | total_sent</param>
    /// <param name="value">"yyyy-MM-dd HH:mm:ss" (heure du serveur VPN) ou un volume en Go</param>
    /// <param name="action">restrict | delete | reset_total_data_usage</param>
    public async Task CreateJobAsync(string configuration, string peerId, string field, string value, string action, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        await SendAsync(HttpMethod.Post, "api/PeerScheduleJob", new Dictionary<string, object?>
        {
            ["Configuration"] = configuration,
            ["Peer"] = peerId,
            ["Field"] = field,
            ["Operator"] = "lgt",
            ["Value"] = value,
            ["Action"] = action,
        }, ct);
    }

    public async Task DeleteJobAsync(string configuration, string peerId, WgJob job, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        await SendAsync(HttpMethod.Delete, "api/PeerScheduleJob", new Dictionary<string, object?>
        {
            ["JobID"] = job.JobId,
            ["Configuration"] = configuration,
            ["Peer"] = peerId,
            ["Field"] = job.Field,
            ["Operator"] = job.Operator,
            ["Value"] = job.Value,
            ["Action"] = job.Action,
        }, ct);
    }

    // ------------------------------------------------------------------ Validation

    public bool IsAllowed(string configuration)
    {
        if (!ConfigName().IsMatch(configuration)) return false;
        var allowed = options.Value.AllowedConfigurations;
        return allowed.Count == 0 || allowed.Contains(configuration, StringComparer.OrdinalIgnoreCase);
    }

    public static bool IsValidPeerId(string? id) => id is not null && PeerKey().IsMatch(id);

    private void EnsureAllowed(string configuration)
    {
        if (!IsAllowed(configuration))
            throw new WgDashboardException($"Interface « {configuration} » inconnue ou non gérée par le portail.");
    }

    // ------------------------------------------------------------------ Interne

    private async Task PeersAction(string endpoint, string configuration, IEnumerable<string> peerIds, CancellationToken ct)
    {
        EnsureAllowed(configuration);
        var ids = peerIds.Where(IsValidPeerId).Distinct().ToArray();
        if (ids.Length == 0) return;
        await SendAsync(HttpMethod.Post, $"api/{endpoint}/{Path(configuration)}",
            new Dictionary<string, object?> { ["peers"] = ids }, ct);
    }

    private async Task<JsonElement> SendAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        if (!Enabled) throw new WgDashboardException("Le VPN n'est pas configuré (WireGuard:BaseUrl / ApiKey).");

        try
        {
            using var req = new HttpRequestMessage(method, path);
            // Corps avec Content-Length explicite (pas de "chunked") : WGDashboard (Flask/WSGI) lit request.get_json().
            if (body is not null)
                req.Content = new StringContent(JsonSerializer.Serialize(body), System.Text.Encoding.UTF8, "application/json");
            using var resp = await http.SendAsync(req, ct);
            var text = await resp.Content.ReadAsStringAsync(ct);

            if (resp.StatusCode == HttpStatusCode.Unauthorized)
                throw new WgDashboardException("Clé API refusée par WGDashboard (WireGuard:ApiKey).");

            JsonDocument doc;
            try { doc = JsonDocument.Parse(text); }
            catch (JsonException)
            {
                log.LogWarning("WGDashboard {Method} {Path} : réponse non JSON (HTTP {Status})", method, path, (int)resp.StatusCode);
                throw new WgDashboardException($"Réponse inattendue de WGDashboard (HTTP {(int)resp.StatusCode}).");
            }

            using (doc)
            {
                var root = doc.RootElement;
                var ok = root.TryGetProperty("status", out var st) && st.ValueKind == JsonValueKind.True;
                if (!ok)
                {
                    var message = root.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String ? m.GetString() : null;
                    log.LogWarning("WGDashboard {Method} {Path} refusé : {Message}", method, path, message);
                    throw new WgDashboardException($"WGDashboard : {message ?? "opération refusée"}.");
                }
                return root.TryGetProperty("data", out var data) ? data.Clone() : default;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            log.LogError(ex, "WGDashboard injoignable ({Method} {Path})", method, path);
            throw new WgDashboardException("WGDashboard est injoignable pour le moment.", ex);
        }
    }

    private static WgPeer MapPeer(string configuration, JsonElement p, bool restricted)
    {
        var jobs = new List<WgJob>();
        if (p.TryGetProperty("jobs", out var j) && j.ValueKind == JsonValueKind.Array)
        {
            foreach (var job in j.EnumerateArray())
                jobs.Add(new WgJob(Str(job, "JobID"), Str(job, "Field"), Str(job, "Operator"), Str(job, "Value"), Str(job, "Action")));
        }

        return new WgPeer
        {
            Configuration = configuration,
            Id = Str(p, "id"),
            Name = Str(p, "name"),
            AllowedIp = Str(p, "allowed_ip"),
            Dns = Str(p, "DNS"),
            EndpointAllowedIp = Str(p, "endpoint_allowed_ip"),
            Mtu = (int)Num(p, "mtu"),
            Keepalive = (int)Num(p, "keepalive"),
            Status = Str(p, "status"),
            LatestHandshake = Str(p, "latest_handshake"),
            Endpoint = Str(p, "endpoint"),
            TotalDataGb = Num(p, "total_data") + Num(p, "cumu_data"),
            ReceivedGb = Num(p, "total_receive") + Num(p, "cumu_receive"),
            SentGb = Num(p, "total_sent") + Num(p, "cumu_sent"),
            Notes = Str(p, "notes"),
            Restricted = restricted,
            Jobs = jobs,
            PrivateKey = Str(p, "private_key"),
            PresharedKey = Str(p, "preshared_key"),
        };
    }

    private static string Path(string configuration) => Uri.EscapeDataString(configuration);

    private static string NewPresharedKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    private static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v)
            ? v.ValueKind switch
            {
                JsonValueKind.String => v.GetString() ?? "",
                JsonValueKind.Number => v.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                _ => "",
            }
            : "";

    private static double Num(JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return 0;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var d)) return d;
        return v.ValueKind == JsonValueKind.String && double.TryParse(v.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out d) ? d : 0;
    }

    private static bool Bool(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    // Noms d'interface Linux (15 caractères max) et clés WireGuard (base64 de 32 octets).
    [GeneratedRegex(@"^[A-Za-z0-9_=+.-]{1,15}$")]
    private static partial Regex ConfigName();

    [GeneratedRegex(@"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")]
    private static partial Regex PeerKey();
}
