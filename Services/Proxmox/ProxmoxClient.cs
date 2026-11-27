using System.Globalization;
using System.Net;
using System.Text.Json;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Proxmox;

public sealed record PveNode(string Name, string Status, double Cpu, int MaxCpu, long Mem, long MaxMem, long Uptime)
{
    public bool Online => Status == "online";
}

/// <summary>VM (qemu) ou conteneur (lxc), d'après /cluster/resources.</summary>
public sealed record PveGuest(int VmId, string Name, string Node, string Type, string Status,
    double Cpu, int MaxCpu, long Mem, long MaxMem, long Uptime, bool Template)
{
    public bool Running => Status == "running";
    public string TypeLabel => Type == "lxc" ? "Conteneur" : "VM";
}

public sealed record PveUser(string UserId, bool Enabled, DateTimeOffset? Expire, string Comment, string Email)
{
    public string Name => UserId[..Math.Max(0, UserId.LastIndexOf('@'))];
    public string Realm => UserId[(UserId.LastIndexOf('@') + 1)..];
}

public sealed record PveTaskResult(string Upid, bool Finished, string ExitStatus, IReadOnlyList<string> Log)
{
    public bool Ok => Finished && ExitStatus == "OK";
}

public sealed class ProxmoxException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Client de l'API REST de Proxmox VE (/api2/json), authentifié par jeton :
/// en-tête « Authorization: PVEAPIToken=utilisateur@realm!jeton=secret » (pas de CSRF avec un jeton).
/// Réponses : { "data": ... }. Corps des requêtes en application/x-www-form-urlencoded.
/// </summary>
public sealed class ProxmoxClient(HttpClient http, IOptions<ProxmoxOptions> options, ILogger<ProxmoxClient> log)
{
    public bool Enabled => options.Value.Enabled;
    public ProxmoxOptions Options => options.Value;

    public static string AuthorizationValue(ProxmoxOptions o) => $"PVEAPIToken={o.TokenId}={o.TokenSecret}";

    public async Task<string> GetVersionAsync(CancellationToken ct)
    {
        var d = await SendAsync(HttpMethod.Get, "version", null, ct);
        return Str(d, "version");
    }

    public async Task<IReadOnlyList<PveNode>> GetNodesAsync(CancellationToken ct)
    {
        var d = await SendAsync(HttpMethod.Get, "nodes", null, ct);
        if (d.ValueKind != JsonValueKind.Array) return [];
        return d.EnumerateArray()
            .Select(n => new PveNode(Str(n, "node"), Str(n, "status"), Num(n, "cpu"), (int)Num(n, "maxcpu"),
                (long)Num(n, "mem"), (long)Num(n, "maxmem"), (long)Num(n, "uptime")))
            .Where(n => n.Name.Length > 0)
            .OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<IReadOnlyList<PveGuest>> GetGuestsAsync(CancellationToken ct)
    {
        var d = await SendAsync(HttpMethod.Get, "cluster/resources?type=vm", null, ct);
        if (d.ValueKind != JsonValueKind.Array) return [];
        return d.EnumerateArray()
            .Select(g => new PveGuest((int)Num(g, "vmid"), Str(g, "name"), Str(g, "node"), Str(g, "type"), Str(g, "status"),
                Num(g, "cpu"), (int)Num(g, "maxcpu"), (long)Num(g, "mem"), (long)Num(g, "maxmem"), (long)Num(g, "uptime"),
                Num(g, "template") != 0))
            .Where(g => g.VmId > 0)
            .OrderBy(g => g.VmId)
            .ToList();
    }

    /// <summary>Comptes Proxmox du royaume donné (nom@realm).</summary>
    public async Task<IReadOnlyList<PveUser>> GetUsersAsync(string realm, CancellationToken ct)
    {
        var d = await SendAsync(HttpMethod.Get, "access/users", null, ct);
        if (d.ValueKind != JsonValueKind.Array) return [];
        var suffix = "@" + realm;
        return d.EnumerateArray()
            .Select(u =>
            {
                var expire = (long)Num(u, "expire");
                return new PveUser(Str(u, "userid"),
                    // « enable » absent = activé (valeur par défaut de Proxmox).
                    !u.TryGetProperty("enable", out var en) || Num(u, "enable") != 0 || en.ValueKind == JsonValueKind.True,
                    expire > 0 ? DateTimeOffset.FromUnixTimeSeconds(expire) : null,
                    Str(u, "comment"), Str(u, "email"));
            })
            .Where(u => u.UserId.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && u.Name.Length > 0)
            .OrderBy(u => u.UserId, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public Task SetUserEnabledAsync(string userId, bool enabled, CancellationToken ct) =>
        SendAsync(HttpMethod.Put, $"access/users/{Uri.EscapeDataString(userId)}",
            new Dictionary<string, string> { ["enable"] = enabled ? "1" : "0" }, ct);

    /// <summary>Lance la synchronisation du royaume. Retourne l'identifiant de la tâche (UPID).</summary>
    public async Task<string> StartRealmSyncAsync(bool dryRun, CancellationToken ct)
    {
        var o = options.Value;
        var form = new Dictionary<string, string> { ["dry-run"] = dryRun ? "1" : "0" };
        if (!string.IsNullOrWhiteSpace(o.RealmSyncScope)) form["scope"] = o.RealmSyncScope.Trim();
        if (!string.IsNullOrWhiteSpace(o.RealmSyncRemoveVanished)) form["remove-vanished"] = o.RealmSyncRemoveVanished.Trim();

        var d = await SendAsync(HttpMethod.Post, $"access/domains/{Uri.EscapeDataString(o.Realm)}/sync", form, ct);
        var upid = d.ValueKind == JsonValueKind.String ? d.GetString() ?? "" : "";
        if (!upid.StartsWith("UPID:", StringComparison.Ordinal))
            throw new ProxmoxException("Proxmox n'a pas renvoyé de tâche de synchronisation.");
        return upid;
    }

    /// <summary>Attend la fin d'une tâche (au plus <paramref name="timeout"/>) puis lit son journal.</summary>
    public async Task<PveTaskResult> WaitTaskAsync(string upid, TimeSpan timeout, CancellationToken ct)
    {
        // UPID:<nœud>:<pid>:<pstart>:<début>:<type>:<id>:<utilisateur>:
        var parts = upid.Split(':');
        if (parts.Length < 3 || parts[1].Length == 0) throw new ProxmoxException("Identifiant de tâche Proxmox invalide.");
        var node = Uri.EscapeDataString(parts[1]);
        var task = Uri.EscapeDataString(upid);

        var finished = false;
        var exit = "";
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (true)
        {
            var s = await SendAsync(HttpMethod.Get, $"nodes/{node}/tasks/{task}/status", null, ct);
            if (Str(s, "status") == "stopped")
            {
                finished = true;
                exit = Str(s, "exitstatus");
                break;
            }
            if (DateTimeOffset.UtcNow >= deadline) break;
            await Task.Delay(TimeSpan.FromSeconds(1), ct);
        }

        var lines = new List<string>();
        var l = await SendAsync(HttpMethod.Get, $"nodes/{node}/tasks/{task}/log?limit=1000", null, ct);
        if (l.ValueKind == JsonValueKind.Array)
            lines.AddRange(l.EnumerateArray().Select(x => Str(x, "t")));
        return new PveTaskResult(upid, finished, exit, lines);
    }

    // ------------------------------------------------------------------ Interne

    private async Task<JsonElement> SendAsync(HttpMethod method, string path, Dictionary<string, string>? form, CancellationToken ct)
    {
        if (!Enabled) throw new ProxmoxException("Proxmox n'est pas configuré (Proxmox:BaseUrl, TokenId, TokenSecret).");

        try
        {
            using var req = new HttpRequestMessage(method, path);
            if (form is not null) req.Content = new FormUrlEncodedContent(form);
            using var resp = await http.SendAsync(req, ct);
            var text = await resp.Content.ReadAsStringAsync(ct);

            if (!resp.IsSuccessStatusCode)
            {
                // Proxmox met la raison dans la ligne de statut (ex. « 403 Permission check failed (/access/groups, User.Modify) »).
                var reason = resp.ReasonPhrase ?? "";
                log.LogWarning("Proxmox {Method} {Path} : HTTP {Status} {Reason}", method, path, (int)resp.StatusCode, reason);
                throw new ProxmoxException(resp.StatusCode switch
                {
                    HttpStatusCode.Unauthorized => "Jeton d'API refusé par Proxmox (Proxmox:TokenId / TokenSecret).",
                    HttpStatusCode.Forbidden => $"Droit refusé par Proxmox : {reason}. Vérifiez les permissions du jeton.",
                    _ => $"Proxmox a refusé l'opération (HTTP {(int)resp.StatusCode}{(reason.Length > 0 ? " : " + reason : "")}).",
                });
            }

            try
            {
                using var doc = JsonDocument.Parse(text);
                return doc.RootElement.TryGetProperty("data", out var data) ? data.Clone() : default;
            }
            catch (JsonException)
            {
                throw new ProxmoxException("Réponse inattendue de Proxmox (pas du JSON).");
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            log.LogError(ex, "Proxmox injoignable ({Method} {Path})", method, path);
            throw new ProxmoxException("Proxmox est injoignable pour le moment (réseau, certificat ou délai dépassé).", ex);
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v)
            ? v.ValueKind switch
            {
                JsonValueKind.String => v.GetString() ?? "",
                JsonValueKind.Number => v.GetRawText(),
                _ => "",
            }
            : "";

    private static double Num(JsonElement e, string name)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(name, out var v)) return 0;
        return v.ValueKind switch
        {
            JsonValueKind.Number when v.TryGetDouble(out var d) => d,
            JsonValueKind.String when double.TryParse(v.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) => d,
            JsonValueKind.True => 1,
            _ => 0,
        };
    }
}
