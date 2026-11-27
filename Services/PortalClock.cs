using System.Globalization;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services;

/// <summary>Conversions entre l'heure locale affichée (Europe/Paris) et l'UTC stocké dans l'AD.</summary>
public sealed class PortalClock
{
    private static readonly CultureInfo Fr = CultureInfo.GetCultureInfo("fr-FR");

    public PortalClock(IOptions<PortalOptions> options)
    {
        Zone = Resolve(options.Value.TimeZone);
    }

    public TimeZoneInfo Zone { get; }

    public string Format(DateTimeOffset? value, string empty = "—") =>
        value is { } v ? TimeZoneInfo.ConvertTime(v, Zone).ToString("dd/MM/yyyy HH:mm", Fr) : empty;

    /// <summary>Valeurs pour &lt;input type=date&gt; et &lt;input type=time&gt;.</summary>
    public (string Date, string Time) ToInputs(DateTimeOffset? value)
    {
        if (value is not { } v) return ("", "");
        var local = TimeZoneInfo.ConvertTime(v, Zone);
        return (local.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), local.ToString("HH:mm", CultureInfo.InvariantCulture));
    }

    public bool TryParseLocal(string? date, string? time, out DateTimeOffset utc)
    {
        utc = default;
        if (!DateOnly.TryParseExact(date?.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d))
            return false;

        var t = TimeOnly.MinValue;
        if (!string.IsNullOrWhiteSpace(time)
            && !TimeOnly.TryParseExact(time.Trim(), ["HH:mm", "HH:mm:ss"], CultureInfo.InvariantCulture, DateTimeStyles.None, out t))
            return false;

        var local = d.ToDateTime(t, DateTimeKind.Unspecified);
        utc = new DateTimeOffset(local, Zone.GetUtcOffset(local)).ToUniversalTime();
        return true;
    }

    private static TimeZoneInfo Resolve(string id)
    {
        if (TimeZoneInfo.TryFindSystemTimeZoneById(id, out var tz)) return tz;
        if (TimeZoneInfo.TryFindSystemTimeZoneById("Romance Standard Time", out tz)) return tz;
        return TimeZoneInfo.Utc;
    }
}
