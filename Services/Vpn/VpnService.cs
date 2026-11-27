using System.Net;
using System.Text.RegularExpressions;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Vpn;

/// <summary>Un peer vu par le portail : état WGDashboard + rattachement AD (l'un ou l'autre peut manquer).</summary>
public sealed record VpnPeerView(string Configuration, string PeerId, WgPeer? Peer, VpnAssignment? Assignment)
{
    public bool Missing => Peer is null;
    public bool Active => Peer is { Restricted: false };
    public bool Orphan => Assignment is null;
    public string Label => Assignment is { Device.Length: > 0 } a ? a.Device : Peer?.Name is { Length: > 0 } n ? n : "(sans nom)";
}

public sealed record VpnPeerRequest(
    string Device,
    string? Address,
    string? Dns,
    string? EndpointAllowedIp,
    int? Mtu,
    int? Keepalive,
    bool PresharedKey);

/// <summary>
/// Logique VPN du portail. Les contrôles « qui a le droit » sont faits par les pages (AdminGuard / propriétaire) ;
/// ce service valide les données, parle à WGDashboard, tient la table de rattachement et trace tout dans l'audit.
/// </summary>
public sealed partial class VpnService(
    WgDashboardClient wg,
    VpnAssignmentRepository repo,
    AuditLog audit,
    IOptions<WireGuardOptions> options)
{
    public bool Enabled => wg.Enabled;
    public WireGuardOptions Options => options.Value;

    // ================================================================== Lecture

    public Task<IReadOnlyList<WgConfiguration>> GetConfigurationsAsync(CancellationToken ct) => wg.GetConfigurationsAsync(ct);

    public async Task<List<VpnPeerView>> GetAllPeersAsync(CancellationToken ct)
    {
        var configs = await wg.GetConfigurationsAsync(ct);
        var assignments = repo.All().ToDictionary(a => Key(a.Configuration, a.PeerId));
        var views = new List<VpnPeerView>();
        var seen = new HashSet<string>();

        foreach (var c in configs)
        {
            foreach (var p in await wg.GetPeersAsync(c.Name, ct))
            {
                var k = Key(c.Name, p.Id);
                seen.Add(k);
                assignments.TryGetValue(k, out var a);
                views.Add(new VpnPeerView(c.Name, p.Id, p, a));
            }
        }

        // Rattachements dont le peer a disparu de WGDashboard (supprimé à la main, interface supprimée...).
        views.AddRange(assignments.Values
            .Where(a => !seen.Contains(Key(a.Configuration, a.PeerId)))
            .Select(a => new VpnPeerView(a.Configuration, a.PeerId, null, a)));
        return views;
    }

    public async Task<List<VpnPeerView>> GetUserPeersAsync(string sam, CancellationToken ct)
    {
        var mine = repo.ForUser(sam);
        var views = new List<VpnPeerView>();
        foreach (var g in mine.GroupBy(a => a.Configuration, StringComparer.OrdinalIgnoreCase))
        {
            var peers = wg.IsAllowed(g.Key) ? await wg.GetPeersAsync(g.Key, ct) : [];
            views.AddRange(g.Select(a => new VpnPeerView(a.Configuration, a.PeerId, peers.FirstOrDefault(p => p.Id == a.PeerId), a)));
        }
        return views;
    }

    public async Task<VpnPeerView> GetPeerAsync(string configuration, string peerId, CancellationToken ct)
    {
        ValidateRef(configuration, peerId);
        var peers = await wg.GetPeersAsync(configuration, ct);
        return new VpnPeerView(configuration, peerId, peers.FirstOrDefault(p => p.Id == peerId), repo.Find(configuration, peerId));
    }

    public int CountForUser(string sam) => repo.CountForUser(sam);

    public VpnAssignment? FindAssignment(string configuration, string peerId) =>
        WgDashboardClient.IsValidPeerId(peerId) ? repo.Find(configuration, peerId) : null;

    // ================================================================== Création / rattachement

    public async Task<WgPeer> CreateForUserAsync(string sam, string configuration, VpnPeerRequest r, string actor, CancellationToken ct)
    {
        var device = r.Device.Trim();
        if (!DeviceName().IsMatch(device))
            throw new WgDashboardException("Nom d'appareil invalide : lettres, chiffres, espace, . _ - (24 caractères max).");
        if (Options.MaxPeersPerUser > 0 && repo.CountForUser(sam) >= Options.MaxPeersPerUser)
            throw new WgDashboardException($"Limite atteinte : {Options.MaxPeersPerUser} appareil(s) VPN maximum par utilisateur.");

        ValidateNetwork(r.Address, r.Dns, r.EndpointAllowedIp, r.Mtu, r.Keepalive, addressRequired: false);

        var peer = await wg.AddPeerAsync(configuration, new WgNewPeer(
            PeerName(sam, device), r.Address, r.Dns, r.EndpointAllowedIp, r.Mtu, r.Keepalive, r.PresharedKey,
            $"Compte AD : {sam}"), ct);

        repo.Add(new VpnAssignment(configuration, peer.Id, sam, device, false, null, DateTimeOffset.UtcNow, actor));
        audit.Success("vpn.peer.create", $"{configuration}/{peer.Id}", $"compte={sam} appareil={device} ip={peer.AllowedIp}");
        return peer;
    }

    public async Task AssignAsync(string configuration, string peerId, string sam, string? device, string actor, CancellationToken ct)
    {
        var view = await GetPeerAsync(configuration, peerId, ct);
        if (view.Peer is null) throw new WgDashboardException("Ce peer n'existe plus dans WGDashboard.");
        if (Options.MaxPeersPerUser > 0 && view.Assignment?.Sam != sam && repo.CountForUser(sam) >= Options.MaxPeersPerUser)
            throw new WgDashboardException($"Limite atteinte : {Options.MaxPeersPerUser} appareil(s) VPN maximum par utilisateur.");

        var label = string.IsNullOrWhiteSpace(device) ? view.Peer.Name : device.Trim();
        if (label.Length > 24) label = label[..24];
        repo.Add(new VpnAssignment(configuration, peerId, sam, label, false, null, DateTimeOffset.UtcNow, actor));
        audit.Success("vpn.peer.assign", $"{configuration}/{peerId}", $"compte={sam}");
    }

    public void Unassign(string configuration, string peerId)
    {
        ValidateRef(configuration, peerId);
        repo.Remove(configuration, peerId);
        audit.Success("vpn.peer.unassign", $"{configuration}/{peerId}");
    }

    // ================================================================== Gestion d'un peer

    public async Task SetEnabledAsync(string configuration, string peerId, bool enabled, CancellationToken ct)
    {
        ValidateRef(configuration, peerId);
        if (enabled) await wg.AllowAsync(configuration, [peerId], ct);
        else await wg.RestrictAsync(configuration, [peerId], ct);

        // Action manuelle : elle prime sur une éventuelle suspension automatique.
        if (repo.Find(configuration, peerId) is not null) repo.SetSuspended(configuration, peerId, false);
        audit.Success(enabled ? "vpn.peer.enable" : "vpn.peer.disable", $"{configuration}/{peerId}");
    }

    public async Task DeleteAsync(string configuration, string peerId, CancellationToken ct)
    {
        var view = await GetPeerAsync(configuration, peerId, ct);
        if (view.Peer is not null)
        {
            // WGDashboard ne supprime que les peers actifs : réactivation éclair puis suppression.
            if (view.Peer.Restricted) await wg.AllowAsync(configuration, [peerId], ct);
            await wg.DeleteAsync(configuration, [peerId], ct);
        }
        repo.Remove(configuration, peerId);
        audit.Success("vpn.peer.delete", $"{configuration}/{peerId}", view.Assignment is { } a ? $"compte={a.Sam}" : "orphelin");
    }

    public async Task UpdateAsync(string configuration, string peerId, WgPeerSettings s, string? device, CancellationToken ct)
    {
        var peer = await RequireActive(configuration, peerId, ct);
        if (s.Name.Length is 0 or > 64 || s.Name.Any(char.IsControl)) throw new WgDashboardException("Nom du peer invalide (64 caractères max).");
        ValidateNetwork(s.AllowedIp, s.Dns, s.EndpointAllowedIp, s.Mtu, s.Keepalive, addressRequired: true);
        if (s.Notes.Length > 500) throw new WgDashboardException("Notes trop longues (500 caractères max).");

        await wg.UpdatePeerAsync(peer, s, ct);

        if (repo.Find(configuration, peerId) is { } a && device is not null)
        {
            var d = device.Trim();
            if (!DeviceName().IsMatch(d)) throw new WgDashboardException("Nom d'appareil invalide.");
            repo.Add(a with { Device = d });
        }
        audit.Success("vpn.peer.update", $"{configuration}/{peerId}");
    }

    public async Task ResetDataAsync(string configuration, string peerId, CancellationToken ct)
    {
        await RequireActive(configuration, peerId, ct);
        await wg.ResetDataUsageAsync(configuration, peerId, ct);
        audit.Success("vpn.peer.reset-data", $"{configuration}/{peerId}");
    }

    /// <param name="kind">date | data</param>
    public async Task AddScheduleAsync(string configuration, string peerId, string kind, string value, string action, CancellationToken ct)
    {
        await RequireActive(configuration, peerId, ct);
        if (action is not ("restrict" or "delete" or "reset_total_data_usage"))
            throw new WgDashboardException("Action planifiée inconnue.");

        string field;
        if (kind == "date")
        {
            if (!DateTime.TryParse(value, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var when))
                throw new WgDashboardException("Date invalide.");
            if (when <= DateTime.Now) throw new WgDashboardException("La date doit être dans le futur.");
            field = "date";
            value = when.ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        }
        else if (kind == "data")
        {
            if (!double.TryParse(value.Replace(',', '.'), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var gb) || gb <= 0 || gb > 100000)
                throw new WgDashboardException("Volume invalide (en Go, supérieur à 0).");
            field = "total_data";
            value = gb.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        else
        {
            throw new WgDashboardException("Type de règle inconnu.");
        }

        await wg.CreateJobAsync(configuration, peerId, field, value, action, ct);
        audit.Success("vpn.peer.schedule.add", $"{configuration}/{peerId}", $"{field} > {value} → {action}");
    }

    public async Task DeleteScheduleAsync(string configuration, string peerId, string jobId, CancellationToken ct)
    {
        var peer = await RequireActive(configuration, peerId, ct);
        var job = peer.Jobs.FirstOrDefault(j => j.JobId == jobId) ?? throw new WgDashboardException("Règle introuvable.");
        await wg.DeleteJobAsync(configuration, peerId, job, ct);
        audit.Success("vpn.peer.schedule.delete", $"{configuration}/{peerId}", job.Label);
    }

    /// <summary>Fichier .conf (contient la clé privée). Le peer doit être actif.</summary>
    public async Task<WgConfigFile> DownloadAsync(string configuration, string peerId, CancellationToken ct)
    {
        await RequireActive(configuration, peerId, ct);
        var file = await wg.DownloadAsync(configuration, peerId, ct);
        audit.Success("vpn.peer.download", $"{configuration}/{peerId}");
        return file;
    }

    public async Task<bool> ToggleConfigurationAsync(string configuration, CancellationToken ct)
    {
        var running = await wg.ToggleConfigurationAsync(configuration, ct);
        audit.Success("vpn.interface.toggle", configuration, running ? "allumée" : "éteinte");
        return running;
    }

    // ================================================================== Cycle de vie des comptes AD

    /// <summary>Désactive les peers actifs d'un compte (compte désactivé, expiré, disparu).</summary>
    public async Task<int> SuspendUserAsync(string sam, string reason, CancellationToken ct)
    {
        var n = 0;
        foreach (var v in await GetUserPeersAsync(sam, ct))
        {
            if (!v.Active) continue;
            await wg.RestrictAsync(v.Configuration, [v.PeerId], ct);
            repo.SetSuspended(v.Configuration, v.PeerId, true);
            n++;
        }
        if (n > 0) audit.Success("vpn.user.suspend", sam, $"{n} peer(s) — {reason}");
        return n;
    }

    /// <summary>Réactive uniquement les peers que le portail avait suspendus automatiquement.</summary>
    public async Task<int> ResumeUserAsync(string sam, CancellationToken ct)
    {
        var n = 0;
        foreach (var v in await GetUserPeersAsync(sam, ct))
        {
            if (v.Assignment is not { SuspendedByPortal: true }) continue;
            if (v.Peer is { Restricted: true })
            {
                await wg.AllowAsync(v.Configuration, [v.PeerId], ct);
                n++;
            }
            repo.SetSuspended(v.Configuration, v.PeerId, false);
        }
        if (n > 0) audit.Success("vpn.user.resume", sam, $"{n} peer(s)");
        return n;
    }

    /// <summary>Compte supprimé : supprime (ou désactive, selon la config) tous ses peers.</summary>
    public async Task<int> RemoveUserAsync(string sam, CancellationToken ct)
    {
        if (!Options.DeletePeersOfDeletedAccounts) return await SuspendUserAsync(sam, "compte supprimé", ct);

        var n = 0;
        foreach (var v in await GetUserPeersAsync(sam, ct))
        {
            if (v.Peer is not null)
            {
                if (v.Peer.Restricted) await wg.AllowAsync(v.Configuration, [v.PeerId], ct);
                await wg.DeleteAsync(v.Configuration, [v.PeerId], ct);
                n++;
            }
            repo.Remove(v.Configuration, v.PeerId);
        }
        audit.Success("vpn.user.remove", sam, $"{n} peer(s) supprimé(s)");
        return n;
    }

    public void MarkOwnerMissing(string sam, DateTimeOffset? since) => repo.SetOwnerMissing(sam, since);

    public IEnumerable<IGrouping<string, VpnAssignment>> AssignmentsByUser() =>
        repo.All().GroupBy(a => a.Sam, StringComparer.OrdinalIgnoreCase);

    // ================================================================== Validation

    private async Task<WgPeer> RequireActive(string configuration, string peerId, CancellationToken ct)
    {
        var view = await GetPeerAsync(configuration, peerId, ct);
        if (view.Peer is null) throw new WgDashboardException("Ce peer n'existe plus dans WGDashboard.");
        if (view.Peer.Restricted) throw new WgDashboardException("Ce peer est désactivé : réactivez-le d'abord.");
        return view.Peer;
    }

    private void ValidateRef(string configuration, string peerId)
    {
        if (!wg.IsAllowed(configuration)) throw new WgDashboardException("Interface inconnue ou non gérée par le portail.");
        if (!WgDashboardClient.IsValidPeerId(peerId)) throw new WgDashboardException("Identifiant de peer invalide.");
    }

    private static void ValidateNetwork(string? address, string? dns, string? routes, int? mtu, int? keepalive, bool addressRequired)
    {
        if (addressRequired && string.IsNullOrWhiteSpace(address)) throw new WgDashboardException("Adresse du peer requise.");
        if (!string.IsNullOrWhiteSpace(address) && !IsCidrList(address)) throw new WgDashboardException("Adresse du peer invalide (ex. 10.0.0.5/32).");
        if (!string.IsNullOrWhiteSpace(routes) && !IsCidrList(routes)) throw new WgDashboardException("Routes invalides (ex. 0.0.0.0/0 ou 192.168.1.0/24, 10.0.0.0/24).");
        if (!string.IsNullOrWhiteSpace(dns) && !dns.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).All(d => IPAddress.TryParse(d, out _)))
            throw new WgDashboardException("DNS invalide : adresses IP séparées par des virgules.");
        if (mtu is < 0 or > 1460) throw new WgDashboardException("MTU invalide (0 à 1460, 0 = par défaut).");
        if (keepalive is < 0 or > 3600) throw new WgDashboardException("Keepalive invalide (0 à 3600 secondes).");
    }

    private static bool IsCidrList(string value) =>
        value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries) is { Length: > 0 } parts
        && parts.All(p => IPNetwork.TryParse(p, out _));

    /// <summary>Nom du peer dans WGDashboard : sert aussi de nom de fichier .conf.</summary>
    private static string PeerName(string sam, string device)
    {
        var raw = $"{sam}-{device}".Replace(' ', '-');
        var clean = new string(raw.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.').ToArray());
        return clean.Length > 40 ? clean[..40] : clean;
    }

    private static string Key(string configuration, string peerId) => $"{configuration.ToLowerInvariant()}|{peerId}";

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,23}$")]
    private static partial Regex DeviceName();
}
