using System.Net.Mail;
using System.Text.RegularExpressions;

namespace IntranetAD.Infrastructure;

/// <summary>Validation des saisies (défense en profondeur : tout est aussi échappé côté LDAP).</summary>
public static partial class InputRules
{
    /// <summary>Identifiant de connexion : sAMAccountName ou UPN.</summary>
    public static bool IsValidLogin(string? v) =>
        !string.IsNullOrWhiteSpace(v) && v.Length <= 256 && (SamLogin().IsMatch(v) || Upn().IsMatch(v));

    /// <summary>sAMAccountName d'un utilisateur (20 caractères max côté AD).</summary>
    public static bool IsValidUserSam(string? v) => !string.IsNullOrEmpty(v) && UserSam().IsMatch(v);

    /// <summary>sAMAccountName d'un groupe.</summary>
    public static bool IsValidGroupSam(string? v) => !string.IsNullOrEmpty(v) && GroupSam().IsMatch(v);

    public static bool IsValidUpn(string? v) => !string.IsNullOrEmpty(v) && v.Length <= 256 && Upn().IsMatch(v);

    /// <summary>Nom affichable (CN, nom de groupe) : 1 à 64 caractères, sans caractère de contrôle.</summary>
    public static bool IsValidName(string? v) =>
        !string.IsNullOrWhiteSpace(v) && v.Length <= 64 && v == v.Trim() && !v.Any(char.IsControl);

    /// <summary>Nom d'OU : comme IsValidName, sans les caractères qui prêtent à confusion dans un DN.</summary>
    public static bool IsValidOuName(string? v) => IsValidName(v) && v!.IndexOfAny([',', '=', '+', '<', '>', '#', ';', '"', '\\']) < 0;

    public static bool IsValidEmail(string? v) =>
        !string.IsNullOrWhiteSpace(v) && v.Length <= 256 && MailAddress.TryCreate(v, out var m) && m.Address == v;

    /// <summary>Nom d'ordinateur (NetBIOS 15 caractères, ou nom plus long hérité) : lettres, chiffres, - . _</summary>
    public static bool IsValidComputerName(string? v) => !string.IsNullOrEmpty(v) && ComputerName().IsMatch(v);

    public static bool IsHttpUrl(string? v) =>
        Uri.TryCreate(v, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp);

    /// <summary>
    /// Normalise un numéro : formats FR (06 12 34 56 78, 0033..., +33...) ou international E.164.
    /// </summary>
    public static bool TryNormalizePhone(string? raw, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(raw)) return false;

        var s = new string(raw.Where(c => char.IsAsciiDigit(c) || c == '+').ToArray());
        if (s.StartsWith("00", StringComparison.Ordinal)) s = "+" + s[2..];

        if (s.StartsWith('+'))
        {
            var digits = s[1..];
            if (digits.Length is >= 8 and <= 15 && digits.All(char.IsAsciiDigit) && digits[0] != '0')
            {
                normalized = "+" + digits;
                return true;
            }
            return false;
        }

        if (s.Length == 10 && s[0] == '0' && s[1] != '0' && s.All(char.IsAsciiDigit))
        {
            normalized = "+33" + s[1..];
            return true;
        }
        return false;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$")]
    private static partial Regex SamLogin();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")]
    private static partial Regex UserSam();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")]
    private static partial Regex GroupSam();

    [GeneratedRegex(@"^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+$|^[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+$")]
    private static partial Regex Upn();

    [System.Text.RegularExpressions.GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")]
    private static partial System.Text.RegularExpressions.Regex ComputerName();
}
