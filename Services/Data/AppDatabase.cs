using IntranetAD.Options;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Data;

/// <summary>Base SQLite du portail (catalogue d'outils, rattachements VPN). Hors de wwwroot.</summary>
public sealed class AppDatabase
{
    private readonly string _connectionString;

    public AppDatabase(IOptions<PortalOptions> options, IWebHostEnvironment env)
    {
        var path = options.Value.DatabasePath;
        if (!Path.IsPathRooted(path)) path = Path.Combine(env.ContentRootPath, path);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
        }.ToString();
    }

    public SqliteConnection Open()
    {
        var c = new SqliteConnection(_connectionString);
        c.Open();
        return c;
    }

    public static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
