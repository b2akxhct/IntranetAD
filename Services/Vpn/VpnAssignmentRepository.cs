using System.Globalization;
using IntranetAD.Services.Data;
using Microsoft.Data.Sqlite;

namespace IntranetAD.Services.Vpn;

/// <summary>Rattachement d'un peer WireGuard à un compte AD (source de vérité : le portail, pas le nom du peer).</summary>
public sealed record VpnAssignment(
    string Configuration,
    string PeerId,
    string Sam,
    string Device,
    bool SuspendedByPortal,
    DateTimeOffset? OwnerMissingSince,
    DateTimeOffset CreatedAt,
    string CreatedBy);

public sealed class VpnAssignmentRepository(AppDatabase db)
{
    public void EnsureSchema()
    {
        using var c = db.Open();
        AppDatabase.Exec(c, """
            CREATE TABLE IF NOT EXISTS vpn_peers (
              configuration TEXT NOT NULL,
              peer_id TEXT NOT NULL,
              sam TEXT NOT NULL COLLATE NOCASE,
              device TEXT NOT NULL DEFAULT '',
              suspended_by_portal INTEGER NOT NULL DEFAULT 0,
              owner_missing_since TEXT NULL,
              created_at TEXT NOT NULL DEFAULT (datetime('now')),
              created_by TEXT NOT NULL DEFAULT '',
              PRIMARY KEY (configuration, peer_id)
            );
            """);
        AppDatabase.Exec(c, "CREATE INDEX IF NOT EXISTS idx_vpn_peers_sam ON vpn_peers(sam);");
    }

    public List<VpnAssignment> All() => Query("SELECT * FROM vpn_peers ORDER BY sam, device");

    public List<VpnAssignment> ForUser(string sam) =>
        Query("SELECT * FROM vpn_peers WHERE sam = $sam ORDER BY device", ("$sam", sam));

    public int CountForUser(string sam)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM vpn_peers WHERE sam = $sam";
        cmd.Parameters.AddWithValue("$sam", sam);
        return Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    public VpnAssignment? Find(string configuration, string peerId) =>
        Query("SELECT * FROM vpn_peers WHERE configuration = $c AND peer_id = $p", ("$c", configuration), ("$p", peerId))
            .FirstOrDefault();

    public void Add(VpnAssignment a) => Exec("""
        INSERT INTO vpn_peers (configuration, peer_id, sam, device, created_by)
        VALUES ($c, $p, $sam, $device, $by)
        ON CONFLICT(configuration, peer_id) DO UPDATE SET sam = excluded.sam, device = excluded.device,
            suspended_by_portal = 0, owner_missing_since = NULL
        """, ("$c", a.Configuration), ("$p", a.PeerId), ("$sam", a.Sam), ("$device", a.Device), ("$by", a.CreatedBy));

    public void Remove(string configuration, string peerId) =>
        Exec("DELETE FROM vpn_peers WHERE configuration = $c AND peer_id = $p", ("$c", configuration), ("$p", peerId));

    public void SetSuspended(string configuration, string peerId, bool suspended) =>
        Exec("UPDATE vpn_peers SET suspended_by_portal = $s WHERE configuration = $c AND peer_id = $p",
            ("$s", suspended ? 1 : 0), ("$c", configuration), ("$p", peerId));

    public void SetOwnerMissing(string sam, DateTimeOffset? since) =>
        Exec("UPDATE vpn_peers SET owner_missing_since = $m WHERE sam = $sam",
            ("$m", since?.UtcDateTime.ToString("o", CultureInfo.InvariantCulture)), ("$sam", sam));

    private void Exec(string sql, params (string Name, object? Value)[] args)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    private List<VpnAssignment> Query(string sql, params (string Name, object? Value)[] args)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);

        var list = new List<VpnAssignment>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var missing = r.IsDBNull(r.GetOrdinal("owner_missing_since")) ? null : r.GetString(r.GetOrdinal("owner_missing_since"));
            list.Add(new VpnAssignment(
                r.GetString(r.GetOrdinal("configuration")),
                r.GetString(r.GetOrdinal("peer_id")),
                r.GetString(r.GetOrdinal("sam")),
                r.GetString(r.GetOrdinal("device")),
                r.GetInt64(r.GetOrdinal("suspended_by_portal")) != 0,
                ParseDate(missing),
                ParseDate(r.GetString(r.GetOrdinal("created_at"))) ?? DateTimeOffset.MinValue,
                r.GetString(r.GetOrdinal("created_by"))));
        }
        return list;
    }

    private static DateTimeOffset? ParseDate(string? s) =>
        DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d)
            ? d
            : null;
}
