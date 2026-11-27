using System.Globalization;
using System.Text;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Services.Data;
using Microsoft.Data.Sqlite;

namespace IntranetAD.Services.Audit;

public sealed record AuditEntry(long Id, DateTimeOffset At, string Actor, string Ip, string Action, string Target, bool Ok, string Detail);

/// <summary>Critères de recherche du journal. Les champs texte sont des recherches « contient ».</summary>
public sealed record AuditFilter(
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    string? Actor = null,
    string? Action = null,
    string? Target = null,
    bool? Ok = null);

/// <summary>
/// Journal d'audit en SQLite (table audit_log). Les lignes « AUDIT » des logs Serilog restent écrites
/// en parallèle : copie de secours si la base est indisponible.
/// </summary>
public sealed class AuditRepository(AppDatabase db)
{
    private const string TimeFormat = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'";

    public void EnsureSchema()
    {
        using var c = db.Open();
        AppDatabase.Exec(c, """
            CREATE TABLE IF NOT EXISTS audit_log (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              at TEXT NOT NULL,
              actor TEXT NOT NULL,
              ip TEXT NOT NULL,
              action TEXT NOT NULL,
              target TEXT NOT NULL,
              ok INTEGER NOT NULL,
              detail TEXT NOT NULL DEFAULT ''
            );
            """);
        AppDatabase.Exec(c, "CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);");
        AppDatabase.Exec(c, "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, at);");
        AppDatabase.Exec(c, "CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor, at);");
    }

    public void Insert(DateTimeOffset at, string actor, string ip, string action, string target, bool ok, string detail)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = """
            INSERT INTO audit_log (at, actor, ip, action, target, ok, detail)
            VALUES ($at, $actor, $ip, $action, $target, $ok, $detail)
            """;
        cmd.Parameters.AddWithValue("$at", Format(at));
        cmd.Parameters.AddWithValue("$actor", Cut(actor, 256));
        cmd.Parameters.AddWithValue("$ip", Cut(ip, 64));
        cmd.Parameters.AddWithValue("$action", Cut(action, 128));
        cmd.Parameters.AddWithValue("$target", Cut(target, 1024));
        cmd.Parameters.AddWithValue("$ok", ok ? 1 : 0);
        cmd.Parameters.AddWithValue("$detail", Cut(detail, 2000));
        cmd.ExecuteNonQuery();
    }

    public PagedResult<AuditEntry> Search(AuditFilter f, int page, int pageSize)
    {
        pageSize = Math.Clamp(pageSize, 1, 500);
        using var c = db.Open();

        using var count = c.CreateCommand();
        var where = Where(count, f);
        count.CommandText = $"SELECT COUNT(*) FROM audit_log {where}";
        var total = Convert.ToInt32(count.ExecuteScalar(), CultureInfo.InvariantCulture);

        var pages = Math.Max(1, (total + pageSize - 1) / pageSize);
        page = Math.Clamp(page, 1, pages);

        using var cmd = c.CreateCommand();
        where = Where(cmd, f);
        cmd.CommandText = $"SELECT * FROM audit_log {where} ORDER BY at DESC, id DESC LIMIT $limit OFFSET $offset";
        cmd.Parameters.AddWithValue("$limit", pageSize);
        cmd.Parameters.AddWithValue("$offset", (page - 1) * pageSize);
        return new PagedResult<AuditEntry>(Read(cmd), page, pageSize, total);
    }

    /// <summary>Lignes pour l'export (les plus récentes d'abord), limitées à <paramref name="max"/>.</summary>
    public List<AuditEntry> Export(AuditFilter f, int max)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        var where = Where(cmd, f);
        cmd.CommandText = $"SELECT * FROM audit_log {where} ORDER BY at DESC, id DESC LIMIT $limit";
        cmd.Parameters.AddWithValue("$limit", max);
        return Read(cmd);
    }

    public List<AuditEntry> Recent(int count, AuditFilter? f = null)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        var where = Where(cmd, f ?? new AuditFilter());
        cmd.CommandText = $"SELECT * FROM audit_log {where} ORDER BY at DESC, id DESC LIMIT $limit";
        cmd.Parameters.AddWithValue("$limit", count);
        return Read(cmd);
    }

    public int Count(AuditFilter f)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        var where = Where(cmd, f);
        cmd.CommandText = $"SELECT COUNT(*) FROM audit_log {where}";
        return Convert.ToInt32(cmd.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    /// <summary>Actions distinctes (liste de choix du filtre).</summary>
    public List<string> Actions()
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT DISTINCT action FROM audit_log ORDER BY action";
        var list = new List<string>();
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    public int PurgeBefore(DateTimeOffset limit)
    {
        using var c = db.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM audit_log WHERE at < $limit";
        cmd.Parameters.AddWithValue("$limit", Format(limit));
        return cmd.ExecuteNonQuery();
    }

    // ------------------------------------------------------------------ Interne

    private static string Where(SqliteCommand cmd, AuditFilter f)
    {
        var clauses = new List<string>();
        if (f.From is { } from) { clauses.Add("at >= $from"); cmd.Parameters.AddWithValue("$from", Format(from)); }
        if (f.To is { } to) { clauses.Add("at < $to"); cmd.Parameters.AddWithValue("$to", Format(to)); }
        Contains(cmd, clauses, "actor", "$actor", f.Actor);
        Contains(cmd, clauses, "target", "$target", f.Target);
        if (!string.IsNullOrWhiteSpace(f.Action))
        {
            // « user.disable » exact, ou « user. » = toutes les actions de la famille.
            var a = f.Action.Trim();
            if (a.EndsWith('.')) { clauses.Add("action LIKE $action ESCAPE '\\'"); cmd.Parameters.AddWithValue("$action", EscapeLike(a) + "%"); }
            else { clauses.Add("action = $action"); cmd.Parameters.AddWithValue("$action", a); }
        }
        if (f.Ok is { } ok) { clauses.Add("ok = $ok"); cmd.Parameters.AddWithValue("$ok", ok ? 1 : 0); }
        return clauses.Count == 0 ? "" : "WHERE " + string.Join(" AND ", clauses);
    }

    private static void Contains(SqliteCommand cmd, List<string> clauses, string column, string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return;
        clauses.Add($"{column} LIKE {name} ESCAPE '\\'");
        cmd.Parameters.AddWithValue(name, "%" + EscapeLike(value.Trim()) + "%");
    }

    private static string EscapeLike(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s)
        {
            if (ch is '%' or '_' or '\\') sb.Append('\\');
            sb.Append(ch);
        }
        return sb.ToString();
    }

    private static List<AuditEntry> Read(SqliteCommand cmd)
    {
        var list = new List<AuditEntry>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            var at = DateTimeOffset.TryParseExact(r.GetString(r.GetOrdinal("at")), TimeFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var d) ? d : DateTimeOffset.MinValue;
            list.Add(new AuditEntry(
                r.GetInt64(r.GetOrdinal("id")),
                at,
                r.GetString(r.GetOrdinal("actor")),
                r.GetString(r.GetOrdinal("ip")),
                r.GetString(r.GetOrdinal("action")),
                r.GetString(r.GetOrdinal("target")),
                r.GetInt64(r.GetOrdinal("ok")) != 0,
                r.GetString(r.GetOrdinal("detail"))));
        }
        return list;
    }

    private static string Format(DateTimeOffset d) => d.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture);

    private static string Cut(string? s, int max) => s is null ? "" : s.Length <= max ? s : s[..max];
}
