using IntranetAD.Infrastructure;
using IntranetAD.Infrastructure.Ldap;

namespace IntranetAD.Services;

public sealed record ProfileFields(
    string? GivenName,
    string? Sn,
    string? Mail,
    string? Telephone,
    string? Website,
    string? Address,
    string? DisplayName = null,
    string? Description = null);

/// <summary>
/// Valide une saisie de profil et calcule uniquement les attributs qui changent.
/// Le DN cible ne vient jamais du formulaire : il est fourni par l'appelant (session ou garde admin).
/// </summary>
public static class ProfileChanges
{
    public static Dictionary<string, string?> Build(AdUser current, ProfileFields input, bool includeAdminFields, out string? error)
    {
        string? err = null;
        var changes = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        string? Clean(string? value, int max, string label)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            var v = value.Trim();
            if (v.Length > max || v.Any(char.IsControl))
            {
                err ??= $"{label} : {max} caractères maximum, sans caractère spécial de contrôle.";
                return null;
            }
            return v;
        }

        var givenName = Clean(input.GivenName, 64, "Prénom");
        var sn = Clean(input.Sn, 64, "Nom");
        var mail = Clean(input.Mail, 256, "Email");
        var phone = Clean(input.Telephone, 32, "Téléphone");
        var website = Clean(input.Website, 512, "Site web");
        var address = Clean(input.Address, 1024, "Adresse");

        if (mail is not null && !InputRules.IsValidEmail(mail))
            err ??= "Email invalide.";
        if (phone is not null)
        {
            if (InputRules.TryNormalizePhone(phone, out var normalized)) phone = normalized;
            else err ??= "Téléphone invalide (ex. 06 12 34 56 78 ou +33612345678).";
        }
        if (website is not null && !InputRules.IsHttpUrl(website))
            err ??= "Site web : saisissez une URL complète (https://...).";

        string? displayName = null, description = null;
        if (includeAdminFields)
        {
            displayName = Clean(input.DisplayName, 256, "Nom affiché");
            description = Clean(input.Description, 1024, "Description");
        }

        error = err;
        if (err is not null) return changes;

        Diff(changes, "givenName", givenName, current.GivenName);
        Diff(changes, "sn", sn, current.Sn);
        Diff(changes, "mail", mail, current.Mail);
        Diff(changes, "telephoneNumber", phone, current.Telephone);
        Diff(changes, "wWWHomePage", website, current.HomePage);
        Diff(changes, "streetAddress", address, current.StreetAddress);
        if (includeAdminFields)
        {
            Diff(changes, "displayName", displayName, current.DisplayName);
            Diff(changes, "description", description, current.Description);
        }
        return changes;
    }

    private static void Diff(Dictionary<string, string?> changes, string attribute, string? wanted, string? current)
    {
        var cur = string.IsNullOrWhiteSpace(current) ? null : current.Trim();
        if (!string.Equals(wanted, cur, StringComparison.Ordinal))
            changes[attribute] = wanted;
    }
}
