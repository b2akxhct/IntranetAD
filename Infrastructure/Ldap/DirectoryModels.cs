namespace IntranetAD.Infrastructure.Ldap;

public sealed class AdUser
{
    public required string Dn { get; init; }
    public required string Sam { get; init; }
    public string? Upn { get; init; }
    public string? Cn { get; init; }
    public string? GivenName { get; init; }
    public string? Sn { get; init; }
    public string? DisplayName { get; init; }
    public string? Mail { get; init; }
    public string? Telephone { get; init; }
    public string? HomePage { get; init; }
    public string? StreetAddress { get; init; }
    public string? Description { get; init; }
    /// <summary>Groupes dont le compte est membre DIRECT (attribut memberOf : n'inclut pas le groupe principal).</summary>
    public IReadOnlyList<string> MemberOf { get; init; } = [];
    /// <summary>SID du compte (S-1-5-21-…-RID).</summary>
    public string? Sid { get; init; }
    /// <summary>RID du groupe principal (513 = Utilisateurs du domaine par défaut).</summary>
    public int PrimaryGroupId { get; init; }
    /// <summary>DN du groupe principal, résolu à la lecture du compte (null si non résolu).</summary>
    public string? PrimaryGroupDn { get; internal set; }
    public bool Disabled { get; init; }
    public bool LockedOut { get; init; }
    public bool MustChangePassword { get; init; }
    public bool IsPrivileged { get; init; }
    public DateTimeOffset? AccountExpires { get; init; }
    public DateTimeOffset? PasswordLastSet { get; init; }
    public DateTimeOffset? LastLogon { get; init; }
    public DateTimeOffset? Created { get; init; }

    public string Label
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(DisplayName)) return DisplayName!;
            var full = $"{GivenName} {Sn}".Trim();
            return full.Length > 0 ? full : Sam;
        }
    }

    public bool IsExpired(DateTimeOffset now) => AccountExpires is { } e && e <= now;

    public bool CanSignIn(DateTimeOffset now) => !Disabled && !LockedOut && !MustChangePassword && !IsExpired(now);

    /// <summary>Tous les groupes : directs + groupe principal.</summary>
    public IReadOnlyList<string> AllGroups =>
        PrimaryGroupDn is { } pg && !MemberOf.Any(m => LdapSyntax.SameDn(m, pg)) ? [pg, .. MemberOf] : MemberOf;

    public bool IsPrimaryGroup(string? groupDn) => PrimaryGroupDn is { } pg && LdapSyntax.SameDn(pg, groupDn);

    /// <summary>Le compte est-il membre (direct ou via son groupe principal) de ce groupe ?</summary>
    public bool IsMemberOf(string? groupDn) => IsPrimaryGroup(groupDn) || MemberOf.Any(m => LdapSyntax.SameDn(m, groupDn));

    public IEnumerable<string> GroupNames => AllGroups.Select(LdapSyntax.FirstValue);
}

/// <summary>État d'un compte pour le tableau de bord (lecture légère, sans groupes).</summary>
public sealed record AccountHealth(
    string Dn,
    string Sam,
    string Label,
    bool Disabled,
    bool Locked,
    bool Privileged,
    bool MustChangePassword,
    bool PasswordNeverExpires,
    DateTimeOffset? AccountExpires,
    DateTimeOffset? PasswordExpires,
    DateTimeOffset? LastLogon,
    DateTimeOffset? Created);

public sealed record AdGroup(
    string Dn,
    string Cn,
    string? Sam,
    string? Description,
    int GroupType,
    bool IsPrivileged,
    string? Sid = null,
    bool IsCritical = false)
{
    public bool IsSecurity => (GroupType & unchecked((int)0x80000000)) != 0;

    /// <summary>Groupe intégré (CN=Builtin : Administrateurs, Utilisateurs, Opérateurs de sauvegarde…).</summary>
    public bool IsBuiltin =>
        (GroupType & 0x1) != 0
        || (Sid?.StartsWith("S-1-5-32-", StringComparison.Ordinal) ?? false)
        || LdapSyntax.SplitDn(Dn).Skip(1).FirstOrDefault()?.Equals("CN=Builtin", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>RID (dernier élément du SID) : 512 Admins du domaine, 513 Utilisateurs du domaine, etc.</summary>
    public int? Rid => Sid is { } s && int.TryParse(s[(s.LastIndexOf('-') + 1)..], out var r) ? r : null;

    /// <summary>Partie « domaine » du SID (sans le RID).</summary>
    public string? DomainSid => Sid is { } s && s.LastIndexOf('-') is > 0 and var i ? s[..i] : null;

    /// <summary>L'AD n'accepte comme groupe principal qu'un groupe de sécurité global ou universel du domaine.</summary>
    public bool CanBePrimary => IsSecurity && !IsBuiltin && (GroupType & 0xA) != 0 && Rid is not null;

    public string ScopeLabel => (GroupType & 0xE) switch
    {
        0x2 => "Global",
        0x4 => "Domaine local",
        0x8 => "Universel",
        _ => "Système",
    };

    public string TypeLabel => $"{ScopeLabel} · {(IsSecurity ? "Sécurité" : "Distribution")}";
}

public enum GroupScope { Global, DomainLocal, Universal }

/// <summary>Membre d'un groupe.</summary>
public sealed record AdMember(
    string Dn,
    string Name,
    string? Sam,
    string Kind,          // user, group, computer, foreign, other
    bool ViaPrimaryGroup, // membre parce que c'est son groupe principal (absent de l'attribut member)
    bool Disabled)
{
    public string KindLabel => Kind switch
    {
        "user" => "Utilisateur",
        "group" => "Groupe",
        "computer" => "Ordinateur",
        "foreign" => "Externe",
        _ => "Objet",
    };
}

public sealed record AdContainer(string Dn, string Name, string? Description, string Kind, int Depth, bool? IsProtected)
{
    /// <summary>Libellé indenté pour les listes déroulantes.</summary>
    public string Label => Depth == 0 ? Name : new string(' ', Depth * 3) + "└ " + Name;

    public bool IsOu => Kind == "ou";
}

public enum UserStateFilter { All, Enabled, Disabled, Locked }

public enum ComputerStateFilter { All, Assigned, Unassigned, Disabled, Inactive }

/// <summary>Ordinateur de l'annuaire.</summary>
public sealed record AdComputer(
    string Dn,
    string Name,
    string? DnsHostName,
    string? OperatingSystem,
    string? OsVersion,
    string? Description,
    string? ManagedBy,
    bool Disabled,
    bool IsDomainController,
    bool IsCritical,
    DateTimeOffset? LastLogon,
    DateTimeOffset? Created)
{
    public string Container => LdapSyntax.Parent(Dn);

    public string OsLabel =>
        string.IsNullOrWhiteSpace(OperatingSystem) ? "—"
        : string.IsNullOrWhiteSpace(OsVersion) ? OperatingSystem!
        : $"{OperatingSystem} ({OsVersion})";
}

/// <summary>Compte désigné par un DN (affichage d'un « Géré par »).</summary>
public sealed record AdUserRef(string Dn, string Sam, string Label);

public enum AuthStatus { Failed, Success, PasswordChangeRequired }

public sealed record AuthResult(AuthStatus Status, AdUser? User)
{
    public static readonly AuthResult Fail = new(AuthStatus.Failed, null);
    public static AuthResult Ok(AdUser user) => new(AuthStatus.Success, user);
    public static AuthResult MustChange(AdUser user) => new(AuthStatus.PasswordChangeRequired, user);
}

public sealed record NewUserRequest(
    string ContainerDn,
    string Cn,
    string Sam,
    string Upn,
    string? GivenName,
    string? Sn,
    string? Mail,
    string? Description,
    string Password,
    bool Enabled,
    bool MustChangePassword,
    DateTimeOffset? Expires);

public sealed record UpdateOuRequest(
    string Dn,
    string? NewName,
    string? NewParentDn,
    string? Description,   // null = ne pas toucher, "" = effacer
    bool? Protect);        // null = ne pas toucher

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Page, int PageSize, int Total)
{
    public bool Truncated { get; init; }
    public bool HasPrevious => Page > 1;
    public bool HasNext => Page * PageSize < Total;
    public int TotalPages => Math.Max(1, (Total + PageSize - 1) / PageSize);
}

public static class PagedResult
{
    public static PagedResult<T> Create<T>(IReadOnlyList<T> all, int page, int pageSize, bool truncated)
    {
        pageSize = Math.Clamp(pageSize, 1, 500);
        var pages = Math.Max(1, (all.Count + pageSize - 1) / pageSize);
        page = Math.Clamp(page, 1, pages);
        var items = all.Skip((page - 1) * pageSize).Take(pageSize).ToList();
        return new PagedResult<T>(items, page, pageSize, all.Count) { Truncated = truncated };
    }
}

/// <summary>Erreur annuaire déjà traduite en message affichable à l'utilisateur.</summary>
public sealed class DirectoryOperationFailedException(string message, Exception? inner = null) : Exception(message, inner);
