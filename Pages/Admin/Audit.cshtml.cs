using System.Globalization;
using System.Text;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Services;
using IntranetAD.Services.Audit;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin;

/// <summary>Journal d'audit : consultation filtrée et export CSV (réservé aux administrateurs du portail).</summary>
public sealed class AuditModel(AuditRepository repository, AuditLog audit, PortalClock clock, ILogger<AuditModel> log) : AppPageModel
{
    public const int PageSize = 50;
    public const int ExportMax = 50_000;

    [BindProperty(SupportsGet = true)] public string? From { get; set; }
    [BindProperty(SupportsGet = true)] public string? To { get; set; }
    [BindProperty(SupportsGet = true)] public string? Actor { get; set; }
    [BindProperty(SupportsGet = true, Name = "act")] public string? ActionName { get; set; }
    [BindProperty(SupportsGet = true)] public string? Target { get; set; }
    [BindProperty(SupportsGet = true)] public string? Result { get; set; }
    [BindProperty(SupportsGet = true, Name = "p")] public int PageNumber { get; set; } = 1;

    public PagedResult<AuditEntry>? Entries { get; private set; }
    public IReadOnlyList<string> Actions { get; private set; } = [];
    public string? Error { get; private set; }
    public PortalClock Clock => clock;

    /// <summary>Paramètres de la recherche courante (liens de pagination et d'export).</summary>
    public Dictionary<string, string> RouteValues => new Dictionary<string, string?>
        {
            ["from"] = From, ["to"] = To, ["actor"] = Actor, ["act"] = ActionName, ["target"] = Target, ["result"] = Result,
        }
        .Where(kv => !string.IsNullOrWhiteSpace(kv.Value))
        .ToDictionary(kv => kv.Key, kv => kv.Value!.Trim());

    public Dictionary<string, string> PageRoute(int page) =>
        new(RouteValues) { ["p"] = page.ToString(CultureInfo.InvariantCulture) };

    public void OnGet()
    {
        try
        {
            Actions = repository.Actions();
            Entries = repository.Search(BuildFilter(), PageNumber, PageSize);
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException)
        {
            log.LogError(ex, "Lecture du journal d'audit impossible");
            Error = "Journal d'audit illisible pour le moment.";
        }
    }

    public IActionResult OnGetExport()
    {
        var filter = BuildFilter();
        var rows = repository.Export(filter, ExportMax);
        audit.Success("audit.export", $"{rows.Count} ligne(s)", Describe());

        var sb = new StringBuilder();
        sb.AppendLine("Date;Auteur;IP;Action;Cible;Résultat;Détail");
        foreach (var e in rows)
        {
            sb.Append(TimeZoneInfo.ConvertTime(e.At, clock.Zone).ToString("dd/MM/yyyy HH:mm:ss", CultureInfo.InvariantCulture)).Append(';')
              .Append(Cell(e.Actor)).Append(';')
              .Append(Cell(e.Ip)).Append(';')
              .Append(Cell(e.Action)).Append(';')
              .Append(Cell(e.Target)).Append(';')
              .Append(e.Ok ? "OK" : "ÉCHEC").Append(';')
              .Append(Cell(e.Detail)).Append("\r\n");
        }
        // UTF-8 avec BOM et « ; » : ouverture directe dans Excel en français.
        var bytes = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();
        var name = $"audit-{TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, clock.Zone):yyyyMMdd-HHmm}.csv";
        return File(bytes, "text/csv; charset=utf-8", name);
    }

    private AuditFilter BuildFilter()
    {
        DateTimeOffset? from = clock.TryParseLocal(From, null, out var f) ? f : null;
        DateTimeOffset? to = clock.TryParseLocal(To, null, out var t) ? t.AddDays(1) : null; // date de fin incluse
        bool? ok = Result switch { "ok" => true, "fail" => false, _ => null };
        return new AuditFilter(from, to, Trim(Actor), Trim(ActionName), Trim(Target), ok);
    }

    private string Describe() =>
        string.Join(" ", RouteValues.Select(kv => $"{kv.Key}={kv.Value}"));

    private static string? Trim(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim()[..Math.Min(s.Trim().Length, 128)];

    /// <summary>Cellule CSV : guillemets si besoin, et neutralisation des formules (=, +, -, @) pour Excel.</summary>
    private static string Cell(string? value)
    {
        var v = value ?? "";
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r') v = "'" + v;
        return v.IndexOfAny([';', '"', '\r', '\n']) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }
}
