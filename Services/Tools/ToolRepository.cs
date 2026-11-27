using System.Text.Json;
using IntranetAD.Services.Data;
using Microsoft.Data.Sqlite;

namespace IntranetAD.Services.Tools;

public sealed class Tool
{
    public long Id { get; set; }
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
    public string Url { get; set; } = "";
    public string Icon { get; set; } = "";
    /// <summary>CN des groupes autorisés ; vide = visible par tous les utilisateurs connectés.</summary>
    public List<string> GroupCns { get; set; } = [];
    public int SortOrder { get; set; } = 1000;
    public string Instructions { get; set; } = "";
    public string LoginHintPrefix { get; set; } = "";
    public string LoginHintSuffix { get; set; } = "";
    public bool ShowLoginHint { get; set; }
    public bool Enabled { get; set; } = true;
    /// <summary>Afficher l'état (en ligne / hors ligne) sur la tuile, testé régulièrement depuis le serveur.</summary>
    public bool Monitor { get; set; } = true;
    /// <summary>URL testée à la place de <see cref="Url"/> (ex. adresse interne), vide = Url.</summary>
    public string CheckUrl { get; set; } = "";

    public string EffectiveCheckUrl => string.IsNullOrWhiteSpace(CheckUrl) ? Url : CheckUrl;
}

/// <summary>
/// Catalogue d'outils en SQLite. Schéma identique à l'ancien intranet.sqlite :
/// il suffit de copier l'ancien fichier dans App_Data pour reprendre les outils existants.
/// Le fichier est hors de wwwroot : il n'est jamais téléchargeable.
/// </summary>
public sealed class ToolRepository(AppDatabase db)
{
    public void EnsureSchema()
    {
        using var c = Open();
        Exec(c, "PRAGMA journal_mode=WAL;");
        Exec(c, """
            CREATE TABLE IF NOT EXISTS tools (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              title TEXT NOT NULL,
              description TEXT NOT NULL DEFAULT '',
              url TEXT NOT NULL,
              icon TEXT NOT NULL DEFAULT '',
              group_cns TEXT NOT NULL DEFAULT '[]',
              sort_order INTEGER NOT NULL DEFAULT 1000,
              instructions TEXT NOT NULL DEFAULT '',
              login_hint_prefix TEXT NOT NULL DEFAULT '',
              login_hint_suffix TEXT NOT NULL DEFAULT '',
              show_login_hint INTEGER NOT NULL DEFAULT 0,
              enabled INTEGER NOT NULL DEFAULT 1,
              created_at TEXT NOT NULL DEFAULT (datetime('now')),
              updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """);
        Exec(c, "CREATE INDEX IF NOT EXISTS idx_tools_enabled ON tools(enabled, sort_order);");
        // Colonnes ajoutées après coup (base reprise de l'ancien intranet, ou version précédente).
        AddColumnIfMissing(c, "monitor", "INTEGER NOT NULL DEFAULT 1");
        AddColumnIfMissing(c, "check_url", "TEXT NOT NULL DEFAULT ''");
        Exec(c, """
            CREATE TRIGGER IF NOT EXISTS trg_tools_updated
            AFTER UPDATE ON tools
            FOR EACH ROW BEGIN
              UPDATE tools SET updated_at = datetime('now') WHERE id = OLD.id;
            END;
            """);
    }

    public List<Tool> All()
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT * FROM tools ORDER BY sort_order, id";
        return ReadAll(cmd);
    }

    /// <summary>Outils actifs visibles pour un utilisateur, d'après les CN de ses groupes.</summary>
    public List<Tool> VisibleFor(IEnumerable<string> userGroupCns)
    {
        var groups = new HashSet<string>(userGroupCns, StringComparer.OrdinalIgnoreCase);
        return All()
            .Where(t => t.Enabled && (t.GroupCns.Count == 0 || t.GroupCns.Any(groups.Contains)))
            .ToList();
    }

    public Tool? Find(long id)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT * FROM tools WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", id);
        return ReadAll(cmd).FirstOrDefault();
    }

    public long Save(Tool t)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        if (t.Id > 0)
        {
            cmd.CommandText = """
                UPDATE tools SET title=$title, description=$description, url=$url, icon=$icon, group_cns=$groups,
                  sort_order=$sort, instructions=$instructions, login_hint_prefix=$hp, login_hint_suffix=$hs,
                  show_login_hint=$show, enabled=$enabled, monitor=$monitor, check_url=$check
                WHERE id=$id
                """;
            cmd.Parameters.AddWithValue("$id", t.Id);
        }
        else
        {
            cmd.CommandText = """
                INSERT INTO tools (title, description, url, icon, group_cns, sort_order, instructions,
                                   login_hint_prefix, login_hint_suffix, show_login_hint, enabled, monitor, check_url)
                VALUES ($title, $description, $url, $icon, $groups, $sort, $instructions, $hp, $hs, $show, $enabled, $monitor, $check);
                SELECT last_insert_rowid();
                """;
        }
        cmd.Parameters.AddWithValue("$title", t.Title);
        cmd.Parameters.AddWithValue("$description", t.Description);
        cmd.Parameters.AddWithValue("$url", t.Url);
        cmd.Parameters.AddWithValue("$icon", t.Icon);
        cmd.Parameters.AddWithValue("$groups", JsonSerializer.Serialize(t.GroupCns));
        cmd.Parameters.AddWithValue("$sort", t.SortOrder);
        cmd.Parameters.AddWithValue("$instructions", t.Instructions);
        cmd.Parameters.AddWithValue("$hp", t.LoginHintPrefix);
        cmd.Parameters.AddWithValue("$hs", t.LoginHintSuffix);
        cmd.Parameters.AddWithValue("$show", t.ShowLoginHint ? 1 : 0);
        cmd.Parameters.AddWithValue("$enabled", t.Enabled ? 1 : 0);
        cmd.Parameters.AddWithValue("$monitor", t.Monitor ? 1 : 0);
        cmd.Parameters.AddWithValue("$check", t.CheckUrl);

        if (t.Id > 0)
        {
            cmd.ExecuteNonQuery();
            return t.Id;
        }
        return Convert.ToInt64(cmd.ExecuteScalar());
    }

    public void Delete(long id)
    {
        using var c = Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "DELETE FROM tools WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", id);
        cmd.ExecuteNonQuery();
    }

    /// <summary>Monte/descend un outil puis renumérote proprement (10, 20, 30...).</summary>
    public void Move(long id, bool up)
    {
        var list = All();
        var index = list.FindIndex(t => t.Id == id);
        var swapWith = up ? index - 1 : index + 1;
        if (index < 0 || swapWith < 0 || swapWith >= list.Count) return;
        (list[index], list[swapWith]) = (list[swapWith], list[index]);

        using var c = Open();
        using var tx = c.BeginTransaction();
        for (var i = 0; i < list.Count; i++)
        {
            using var cmd = c.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "UPDATE tools SET sort_order = $sort WHERE id = $id";
            cmd.Parameters.AddWithValue("$sort", (i + 1) * 10);
            cmd.Parameters.AddWithValue("$id", list[i].Id);
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    private SqliteConnection Open() => db.Open();

    private static void Exec(SqliteConnection c, string sql) => AppDatabase.Exec(c, sql);

    private static void AddColumnIfMissing(SqliteConnection c, string column, string definition)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM pragma_table_info('tools') WHERE name = $name";
        cmd.Parameters.AddWithValue("$name", column);
        if (Convert.ToInt64(cmd.ExecuteScalar()) == 0) Exec(c, $"ALTER TABLE tools ADD COLUMN {column} {definition};");
    }

    private static List<Tool> ReadAll(SqliteCommand cmd)
    {
        var list = new List<Tool>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            list.Add(new Tool
            {
                Id = r.GetInt64(r.GetOrdinal("id")),
                Title = r.GetString(r.GetOrdinal("title")),
                Description = r.GetString(r.GetOrdinal("description")),
                Url = r.GetString(r.GetOrdinal("url")),
                Icon = r.GetString(r.GetOrdinal("icon")),
                GroupCns = ParseGroups(r.GetString(r.GetOrdinal("group_cns"))),
                SortOrder = r.GetInt32(r.GetOrdinal("sort_order")),
                Instructions = r.GetString(r.GetOrdinal("instructions")),
                LoginHintPrefix = r.GetString(r.GetOrdinal("login_hint_prefix")),
                LoginHintSuffix = r.GetString(r.GetOrdinal("login_hint_suffix")),
                ShowLoginHint = r.GetInt64(r.GetOrdinal("show_login_hint")) != 0,
                Enabled = r.GetInt64(r.GetOrdinal("enabled")) != 0,
                Monitor = r.GetInt64(r.GetOrdinal("monitor")) != 0,
                CheckUrl = r.GetString(r.GetOrdinal("check_url")),
            });
        }
        return list;
    }

    private static List<string> ParseGroups(string json)
    {
        try
        {
            return (JsonSerializer.Deserialize<List<string>>(json) ?? [])
                .Where(g => !string.IsNullOrWhiteSpace(g))
                .Select(g => g.Trim())
                .ToList();
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
