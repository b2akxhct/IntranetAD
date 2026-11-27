using System.Security.Claims;
using System.Text.Encodings.Web;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using Microsoft.AspNetCore.Html;

namespace IntranetAD.Web;

/// <summary>Petits helpers d'affichage partagés par les vues.</summary>
public static class Ui
{
    /// <summary>Initiales (2 lettres) pour les avatars et pastilles : "Bruno Leroy" → "BL", "jellyfin" → "JE".</summary>
    public static string Initials(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "?";
        var words = text.Split([' ', '.', '-', '_'], StringSplitOptions.RemoveEmptyEntries);
        var letters = words.Length >= 2
            ? new[] { words[0][0], words[1][0] }
            : words[0].Take(2).ToArray();
        return new string(letters).ToUpperInvariant();
    }

    /// <summary>Couleur d'avatar stable pour une même valeur (c1 à c5).</summary>
    public static string AvatarClass(string? key) => "c" + (StableHash(key) % 5 + 1);

    /// <summary>Couleur de pastille d'outil stable (l1 à l4).</summary>
    public static string LogoClass(string? key) => "l" + (StableHash(key) % 4 + 1);

    /// <summary>DN avec le premier RDN (l'objet lui-même) mis en avant.</summary>
    public static IHtmlContent Dn(string? dn)
    {
        if (string.IsNullOrEmpty(dn)) return HtmlString.Empty;
        var parts = LdapSyntax.SplitDn(dn);
        var enc = HtmlEncoder.Default;
        var head = enc.Encode(parts[0]);
        var tail = parts.Count > 1 ? "," + enc.Encode(string.Join(",", parts.Skip(1))) : "";
        return new HtmlString($"<span class=\"dn\" title=\"{enc.Encode(dn)}\"><b>{head}</b>{tail}</span>");
    }

    /// <summary>
    /// Chemin lisible d'un conteneur à partir de la base gérée :
    /// "OU=Equipe,OU=Intranet,DC=exemple,DC=local" (base OU=Intranet,...) → ["Intranet", "Equipe"].
    /// </summary>
    public static IReadOnlyList<string> ContainerPath(string? containerDn, string baseDn)
    {
        var parts = LdapSyntax.SplitDn(containerDn);
        if (parts.Count == 0) return [];

        int take;
        if (LdapSyntax.IsSameOrUnder(containerDn, baseDn))
            take = parts.Count - LdapSyntax.Depth(baseDn) + 1;
        else
            take = parts.Count(p => !p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase));

        return parts.Take(Math.Max(1, take)).Reverse().Select(LdapSyntax.FirstValue).ToList();
    }

    /// <summary>Libellé du rôle le plus élevé de l'utilisateur connecté.</summary>
    public static string RoleLabel(ClaimsPrincipal user) =>
        user.IsInRole(Roles.Admin) ? "Admin du portail"
        : user.IsInRole(Roles.UserAdmin) && user.IsInRole(Roles.DomainAdmin) ? "Admin comptes et domaine"
        : user.IsInRole(Roles.UserAdmin) ? "Admin des comptes"
        : user.IsInRole(Roles.DomainAdmin) ? "Admin du domaine"
        : user.IsInRole(Roles.VpnAdmin) ? "Admin VPN"
        : "Utilisateur";

    private static readonly System.Globalization.CultureInfo Fr = System.Globalization.CultureInfo.GetCultureInfo("fr-FR");

    /// <summary>Volume WGDashboard (en Go) → "350 Mo", "1,25 Go".</summary>
    public static string Data(double gb) =>
        gb <= 0 ? "0" : gb < 1 ? (gb * 1024).ToString("0", Fr) + " Mo" : gb.ToString("0.##", Fr) + " Go";

    /// <summary>
    /// Dernier handshake WGDashboard ("No Handshake", "0:01:23", "2 days, 3:04:05") → "il y a 2 min".
    /// </summary>
    public static string Handshake(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw is "N/A" or "No Handshake") return "Jamais";
        var m = System.Text.RegularExpressions.Regex.Match(raw.Trim(), @"^(?:(\d+) days?, )?(\d+):(\d{2}):(\d{2})$");
        if (!m.Success) return raw;
        var span = new TimeSpan(
            m.Groups[1].Success ? int.Parse(m.Groups[1].Value, Fr) : 0,
            int.Parse(m.Groups[2].Value, Fr), int.Parse(m.Groups[3].Value, Fr), int.Parse(m.Groups[4].Value, Fr));
        return span.TotalMinutes < 1 ? "à l'instant"
            : span.TotalHours < 1 ? $"il y a {(int)span.TotalMinutes} min"
            : span.TotalDays < 1 ? $"il y a {(int)span.TotalHours} h"
            : $"il y a {(int)span.TotalDays} j";
    }

    /// <summary>Écart avec maintenant, en jours : "aujourd'hui", "dans 3 j", "il y a 12 j", "jamais".</summary>
    public static string Days(DateTimeOffset? value, string never = "jamais")
    {
        if (value is not { } v) return never;
        var days = (int)Math.Round((v - DateTimeOffset.UtcNow).TotalDays);
        return days == 0 ? "aujourd'hui" : days > 0 ? $"dans {days} j" : $"il y a {-days} j";
    }

    /// <summary>Octets → "512 Mo", "3,2 Go", "1,5 To".</summary>
    public static string Bytes(long bytes)
    {
        if (bytes <= 0) return "0";
        double v = bytes;
        string[] units = ["o", "Ko", "Mo", "Go", "To"];
        var i = 0;
        while (v >= 1024 && i < units.Length - 1) { v /= 1024; i++; }
        return v.ToString(i >= 3 ? "0.#" : "0", Fr) + " " + units[i];
    }

    /// <summary>Durée en secondes → "12 j 4 h", "3 h 20 min", "45 min".</summary>
    public static string Uptime(long seconds)
    {
        if (seconds <= 0) return "—";
        var t = TimeSpan.FromSeconds(seconds);
        return t.TotalDays >= 1 ? $"{(int)t.TotalDays} j {t.Hours} h"
            : t.TotalHours >= 1 ? $"{t.Hours} h {t.Minutes} min"
            : $"{Math.Max(1, t.Minutes)} min";
    }

    /// <summary>Taux 0..1 → pourcentage entier 0..100.</summary>
    public static int Percent(double ratio) => (int)Math.Round(Math.Clamp(ratio, 0, 1) * 100);

    public static int Percent(long used, long max) => max <= 0 ? 0 : Percent((double)used / max);

    /// <summary>Classe CSS d'une jauge selon le taux d'occupation.</summary>
    public static string MeterClass(int percent) => percent >= 90 ? "meter crit" : percent >= 75 ? "meter high" : "meter";

    /// <summary>"DC=exemple,DC=local" → "exemple.local".</summary>
    public static string DomainName(string rootDn) =>
        string.Join(".", LdapSyntax.SplitDn(rootDn)
            .Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .Select(LdapSyntax.FirstValue));

    private static int StableHash(string? s)
    {
        unchecked
        {
            var h = 17;
            foreach (var c in (s ?? "").ToLowerInvariant()) h = h * 31 + c;
            return Math.Abs(h % 1000);
        }
    }
}
