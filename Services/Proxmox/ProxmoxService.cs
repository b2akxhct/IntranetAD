using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Services.Data;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Proxmox;

/// <summary>Compte Proxmox du royaume, avec l'état de son compte AD.</summary>
public sealed record PveUserView(PveUser Pve, AdUser? Ad, bool DisabledByPortal, DateTimeOffset? DisabledAt, string? DisabledReason)
{
    public bool AdActive(DateTimeOffset now) => Ad is not null && !Ad.Disabled && !Ad.IsExpired(now);

    /// <summary>État AD et état Proxmox divergent (compte AD inactif mais encore actif dans Proxmox, ou l'inverse).</summary>
    public bool Mismatch(DateTimeOffset now) => AdActive(now) != Pve.Enabled;
}

public sealed record PveOverview(string Version, IReadOnlyList<PveNode> Nodes, IReadOnlyList<PveGuest> Guests, DateTimeOffset LoadedAt)
{
    public int Running => Guests.Count(g => g.Running && !g.Template);
    public int Stopped => Guests.Count(g => !g.Running && !g.Template);
}

public sealed record PveReconcileResult(int Checked, int Disabled, int Enabled, string? Aborted);

/// <summary>Comptes Proxmox désactivés PAR LE PORTAIL (et seulement eux) : ce sont les seuls qu'il réactive.</summary>
public sealed class ProxmoxStateRepository(AppDatabase db)
{
    public void EnsureSchema()
    {
        using var c = db.Open();
        AppDatabase.Exec(c, """
            CREATE TABLE IF NOT EXISTS pve_disabled (
              userid TEXT PRIMARY KEY COLLATE NOCASE,
              disabled_at TEXT NOT NULL,
              reason TEXT NOT NULL DEFAULT ''
            );
            """);
    }

    public Dictionary<string, (DateTimeOffset At, string Reason)> All()
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT userid, disabled_at, reason FROM pve_disabled";
        var map = new Dictionary<string, (DateTimeOffset, string)>(StringComparer.OrdinalIgnoreCase);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            map[r.GetString(0)] = (DateTimeOffset.TryParse(r.GetString(1), out var d) ? d : DateTimeOffset.MinValue, r.GetString(2));
        return map;
    }

    public void Mark(string userId, string reason)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO pve_disabled (userid, disabled_at, reason) VALUES ($u, $at, $r)
            ON CONFLICT(userid) DO UPDATE SET reason = excluded.reason
            """;
        cmd.Parameters.AddWithValue("$u", userId);
        cmd.Parameters.AddWithValue("$at", DateTimeOffset.UtcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$r", reason);
        cmd.ExecuteNonQuery();
    }

    public void Clear(string userId)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM pve_disabled WHERE userid = $u";
        cmd.Parameters.AddWithValue("$u", userId);
        cmd.ExecuteNonQuery();
    }
}

/// <summary>
/// Proxmox VE côté portail :
/// - état des nœuds, VM et conteneurs (lecture seule) ;
/// - synchronisation du royaume AD (à la demande, ou planifiée) ;
/// - un compte AD désactivé, expiré ou supprimé est désactivé dans Proxmox, puis réactivé quand il revient.
///   Un compte désactivé à la main dans Proxmox n'est jamais réactivé par le portail.
/// </summary>
public sealed class ProxmoxService(
    ProxmoxClient client,
    ProxmoxStateRepository state,
    DirectoryService directory,
    AuditLog audit,
    IMemoryCache cache,
    IOptions<ProxmoxOptions> options,
    ILogger<ProxmoxService> log)
{
    private const string OverviewKey = "pve.overview";

    public bool Enabled => client.Enabled;
    public ProxmoxOptions Options => options.Value;

    public string UserIdFor(string sam) => $"{sam}@{options.Value.Realm}";

    public async Task<PveOverview> GetOverviewAsync(CancellationToken ct, bool fresh = false)
    {
        if (!fresh && cache.TryGetValue(OverviewKey, out PveOverview? cached) && cached is not null) return cached;
        var version = await client.GetVersionAsync(ct);
        var nodes = await client.GetNodesAsync(ct);
        var guests = await client.GetGuestsAsync(ct);
        var o = new PveOverview(version, nodes, guests, DateTimeOffset.UtcNow);
        cache.Set(OverviewKey, o, TimeSpan.FromSeconds(30));
        return o;
    }

    public async Task<List<PveUserView>> GetRealmUsersAsync(CancellationToken ct)
    {
        var users = await client.GetUsersAsync(options.Value.Realm, ct);
        var marks = state.All();
        var list = new List<PveUserView>();
        foreach (var u in users)
        {
            var ad = directory.FindUserBySam(u.Name);
            marks.TryGetValue(u.UserId, out var m);
            var marked = marks.ContainsKey(u.UserId);
            list.Add(new PveUserView(u, ad, marked, marked ? m.At : null, marked ? m.Reason : null));
        }
        return list;
    }

    /// <summary>
    /// Répercute tout de suite un changement fait depuis le portail (désactivation, réactivation, suppression).
    /// Retourne une phrase à ajouter au message de l'utilisateur (vide si rien à faire).
    /// </summary>
    public async Task<string> ApplyAccountChangeAsync(string sam, bool adActive, string reason, CancellationToken ct)
    {
        if (!Enabled || !options.Value.DisableWithAd) return "";
        try
        {
            var userId = UserIdFor(sam);
            var pve = (await client.GetUsersAsync(options.Value.Realm, ct))
                .FirstOrDefault(u => string.Equals(u.UserId, userId, StringComparison.OrdinalIgnoreCase));
            if (pve is null) return "";

            if (!adActive && pve.Enabled)
            {
                await DisableAsync(pve.UserId, reason, ct);
                return " Compte Proxmox désactivé.";
            }
            if (adActive && !pve.Enabled && state.All().ContainsKey(pve.UserId))
            {
                await EnableAsync(pve.UserId, ct);
                return " Compte Proxmox réactivé.";
            }
            return "";
        }
        catch (ProxmoxException ex)
        {
            // Le contrôle périodique rattrapera l'écart.
            return $" Attention, Proxmox non mis à jour : {ex.Message}";
        }
    }

    /// <summary>Aligne tous les comptes du royaume sur l'état de leur compte AD.</summary>
    public async Task<PveReconcileResult> ReconcileAsync(CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var users = await client.GetUsersAsync(options.Value.Realm, ct);
        var marks = state.All();

        // Lecture AD d'abord : en cas d'erreur d'annuaire, rien n'est modifié.
        var adState = new Dictionary<string, AdUser?>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var u in users) adState[u.UserId] = directory.FindUserBySam(u.Name);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Quelle que soit l'erreur d'annuaire (AD injoignable, bibliothèque LDAP...), on ne modifie rien.
            log.LogWarning(ex, "Proxmox : lecture de l'AD impossible, alignement reporté");
            return new PveReconcileResult(users.Count, 0, 0, $"annuaire indisponible ({ex.Message})");
        }

        // Garde-fou : si la majorité des comptes « disparaît » de l'AD, c'est une erreur de configuration
        // (mauvais royaume, mauvais attribut de nom...) et non des suppressions : on ne touche à rien.
        var missing = adState.Count(kv => kv.Value is null);
        if (missing > 3 && missing * 2 > users.Count)
        {
            log.LogWarning("Proxmox : {Missing}/{Total} comptes du royaume introuvables dans l'AD, synchronisation annulée par précaution.",
                missing, users.Count);
            return new PveReconcileResult(users.Count, 0, 0,
                $"{missing} comptes sur {users.Count} introuvables dans l'AD : vérifiez Proxmox:Realm, rien n'a été modifié");
        }

        int disabled = 0, enabled = 0;
        foreach (var u in users)
        {
            ct.ThrowIfCancellationRequested();
            var ad = adState[u.UserId];
            var active = ad is not null && !ad.Disabled && !ad.IsExpired(now);
            if (!active && u.Enabled)
            {
                var reason = ad is null ? "compte introuvable dans l'AD" : ad.Disabled ? "compte AD désactivé" : "compte AD expiré";
                await DisableAsync(u.UserId, reason, ct);
                disabled++;
            }
            else if (active && !u.Enabled && marks.ContainsKey(u.UserId))
            {
                await EnableAsync(u.UserId, ct);
                enabled++;
            }
            else if (active && u.Enabled && marks.ContainsKey(u.UserId))
            {
                state.Clear(u.UserId); // réactivé à la main dans Proxmox
            }
        }
        return new PveReconcileResult(users.Count, disabled, enabled, null);
    }

    public async Task<PveTaskResult> SyncRealmAsync(bool dryRun, CancellationToken ct)
    {
        var action = dryRun ? "proxmox.realm.sync.preview" : "proxmox.realm.sync";
        try
        {
            var upid = await client.StartRealmSyncAsync(dryRun, ct);
            var result = await client.WaitTaskAsync(upid, TimeSpan.FromSeconds(90), ct);
            if (result.Ok) audit.Success(action, options.Value.Realm, $"{result.Log.Count} ligne(s) de journal");
            else audit.Failure(action, options.Value.Realm, result.Finished ? result.ExitStatus : "toujours en cours après 90 s");
            return result;
        }
        catch (ProxmoxException ex)
        {
            audit.Failure(action, options.Value.Realm, ex.Message);
            throw;
        }
    }

    private async Task DisableAsync(string userId, string reason, CancellationToken ct)
    {
        await client.SetUserEnabledAsync(userId, false, ct);
        state.Mark(userId, reason);
        audit.Success("proxmox.user.disable", userId, reason);
    }

    private async Task EnableAsync(string userId, CancellationToken ct)
    {
        await client.SetUserEnabledAsync(userId, true, ct);
        state.Clear(userId);
        audit.Success("proxmox.user.enable", userId, "compte AD de nouveau actif");
    }
}
