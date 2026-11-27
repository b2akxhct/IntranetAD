using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace IntranetAD.Infrastructure.Ldap;

/// <summary>
/// Échappement (RFC 4515 / RFC 4514) et manipulation de DN.
/// Toute valeur saisie par un utilisateur passe par ici avant d'entrer dans un filtre ou un DN.
/// </summary>
public static partial class LdapSyntax
{
    /// <summary>Échappe une valeur pour un filtre LDAP (aucun joker autorisé).</summary>
    public static string EscapeFilter(string value)
    {
        var sb = new StringBuilder(value.Length + 8);
        foreach (var ch in value)
        {
            switch (ch)
            {
                case '\\': sb.Append(@"\5c"); break;
                case '*': sb.Append(@"\2a"); break;
                case '(': sb.Append(@"\28"); break;
                case ')': sb.Append(@"\29"); break;
                case '\0': sb.Append(@"\00"); break;
                default: sb.Append(ch); break;
            }
        }
        return sb.ToString();
    }

    /// <summary>
    /// Construit une valeur de filtre "contient" : l'utilisateur peut utiliser * comme joker,
    /// tout le reste est échappé. Retourne null si la recherche est vide (= tout).
    /// </summary>
    public static string? ContainsPattern(string? query)
    {
        if (string.IsNullOrWhiteSpace(query)) return null;
        var core = MultiStar().Replace(query.Trim(), "*").Trim('*');
        if (core.Length == 0) return null;
        return "*" + string.Join("*", core.Split('*').Select(EscapeFilter)) + "*";
    }

    /// <summary>Échappe une valeur d'attribut pour l'insérer dans un RDN (CN=..., OU=...).</summary>
    public static string EscapeDnValue(string value)
    {
        var sb = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            var special = c is ',' or '+' or '"' or '\\' or '<' or '>' or ';' or '=';
            if (special || (i == 0 && c is ' ' or '#') || (i == value.Length - 1 && c == ' '))
                sb.Append('\\').Append(c);
            else if (c < 0x20)
                sb.Append('\\').Append(((int)c).ToString("x2", CultureInfo.InvariantCulture));
            else
                sb.Append(c);
        }
        return sb.ToString();
    }

    /// <summary>Découpe un DN en RDN en respectant les échappements et les guillemets.</summary>
    public static List<string> SplitDn(string? dn)
    {
        var parts = new List<string>();
        if (string.IsNullOrWhiteSpace(dn)) return parts;

        var sb = new StringBuilder();
        var inQuotes = false;
        for (var i = 0; i < dn.Length; i++)
        {
            var c = dn[i];
            if (c == '\\' && i + 1 < dn.Length)
            {
                sb.Append(c).Append(dn[++i]);
                continue;
            }
            if (c == '"')
            {
                inQuotes = !inQuotes;
                sb.Append(c);
                continue;
            }
            if ((c == ',' || c == ';') && !inQuotes)
            {
                parts.Add(sb.ToString().Trim());
                sb.Clear();
                continue;
            }
            sb.Append(c);
        }
        parts.Add(sb.ToString().Trim());
        return parts;
    }

    /// <summary>Contrôle de forme minimal : chaque RDN est de la forme type=valeur.</summary>
    public static bool LooksLikeDn(string? dn)
    {
        var parts = SplitDn(dn);
        if (parts.Count == 0) return false;
        foreach (var p in parts)
        {
            var eq = p.IndexOf('=');
            if (eq <= 0 || eq == p.Length - 1) return false;
            if (!AttrType().IsMatch(p[..eq].Trim())) return false;
        }
        return true;
    }

    public static string Rdn(string dn) => SplitDn(dn).FirstOrDefault() ?? "";

    public static string Parent(string dn) => string.Join(",", SplitDn(dn).Skip(1));

    /// <summary>Valeur (non échappée) du premier RDN : "CN=Jean\, Paul,OU=..." → "Jean, Paul".</summary>
    public static string FirstValue(string dn)
    {
        var rdn = Rdn(dn);
        var eq = rdn.IndexOf('=');
        return eq < 0 ? rdn : Unescape(rdn[(eq + 1)..]);
    }

    public static bool SameDn(string? a, string? b)
    {
        var pa = SplitDn(a).Select(NormalizeRdn).ToList();
        var pb = SplitDn(b).Select(NormalizeRdn).ToList();
        return pa.Count > 0 && pa.SequenceEqual(pb);
    }

    /// <summary>Vrai si <paramref name="dn"/> est <paramref name="baseDn"/> ou un de ses descendants.</summary>
    public static bool IsSameOrUnder(string? dn, string? baseDn)
    {
        var d = SplitDn(dn).Select(NormalizeRdn).ToList();
        var b = SplitDn(baseDn).Select(NormalizeRdn).ToList();
        if (b.Count == 0 || d.Count < b.Count) return false;
        return d.Skip(d.Count - b.Count).SequenceEqual(b);
    }

    /// <summary>Vrai si <paramref name="dn"/> est un descendant strict de <paramref name="baseDn"/>.</summary>
    public static bool IsStrictlyUnder(string? dn, string? baseDn) => IsSameOrUnder(dn, baseDn) && !SameDn(dn, baseDn);

    public static int Depth(string dn) => SplitDn(dn).Count;

    /// <summary>Clé de tri : les enfants suivent leur parent (DN lu de la racine vers la feuille).</summary>
    public static string TreeSortKey(string dn) =>
        string.Join("\u0001", SplitDn(dn).AsEnumerable().Reverse().Select(r => FirstValueOfRdn(r).ToLowerInvariant()));

    /// <summary>
    /// SID binaire (attribut objectSid) → forme texte S-1-5-21-…, sans dépendre des API Windows.
    /// Format : révision (1 octet), nombre de sous-autorités (1), autorité (6, gros-boutiste), sous-autorités (4 chacune, petit-boutiste).
    /// </summary>
    public static string? SidToString(byte[]? sid)
    {
        if (sid is null || sid.Length < 8) return null;
        int count = sid[1];
        if (sid.Length < 8 + 4 * count) return null;

        long authority = 0;
        for (var i = 2; i < 8; i++) authority = (authority << 8) | sid[i];

        var sb = new StringBuilder($"S-{sid[0]}-{authority}");
        for (var i = 0; i < count; i++)
            sb.Append('-').Append(System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(sid.AsSpan(8 + 4 * i, 4)).ToString(CultureInfo.InvariantCulture));
        return sb.ToString();
    }

    /// <summary>Extrait le code "data XXX" d'un message d'erreur de bind AD (ex. 52e, 773, 532).</summary>
    public static string? ExtractAdDataCode(string? serverMessage)
    {
        if (string.IsNullOrEmpty(serverMessage)) return null;
        var m = DataCode().Match(serverMessage);
        return m.Success ? m.Groups[1].Value.ToLowerInvariant() : null;
    }

    private static string FirstValueOfRdn(string rdn)
    {
        var eq = rdn.IndexOf('=');
        return eq < 0 ? rdn : Unescape(rdn[(eq + 1)..]);
    }

    private static string NormalizeRdn(string rdn)
    {
        var eq = rdn.IndexOf('=');
        if (eq < 0) return rdn.Trim().ToLowerInvariant();
        return rdn[..eq].Trim().ToLowerInvariant() + "=" + Unescape(rdn[(eq + 1)..].Trim()).ToLowerInvariant();
    }

    private static string Unescape(string value)
    {
        var v = value.Trim();
        if (v.Length >= 2 && v[0] == '"' && v[^1] == '"') v = v[1..^1];

        var bytes = new List<byte>();
        var sb = new StringBuilder();
        void FlushBytes()
        {
            if (bytes.Count == 0) return;
            sb.Append(Encoding.UTF8.GetString(bytes.ToArray()));
            bytes.Clear();
        }

        for (var i = 0; i < v.Length; i++)
        {
            if (v[i] == '\\' && i + 1 < v.Length)
            {
                if (i + 2 < v.Length && IsHex(v[i + 1]) && IsHex(v[i + 2]))
                {
                    bytes.Add(byte.Parse(v.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    i += 2;
                    continue;
                }
                FlushBytes();
                sb.Append(v[++i]);
                continue;
            }
            FlushBytes();
            sb.Append(v[i]);
        }
        FlushBytes();
        return sb.ToString();
    }

    private static bool IsHex(char c) => c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';

    [GeneratedRegex(@"\*{2,}")]
    private static partial Regex MultiStar();

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9-]*$")]
    private static partial Regex AttrType();

    [GeneratedRegex(@"data ([0-9a-fA-F]+)")]
    private static partial Regex DataCode();
}
