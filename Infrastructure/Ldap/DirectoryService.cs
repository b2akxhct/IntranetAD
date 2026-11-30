using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net;
using System.Text;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Infrastructure.Ldap;

/// <summary>
/// Toutes les opérations Active Directory du portail.
/// Les contrôles d'autorisation (qui a le droit de faire quoi, sur quel objet) sont faits par
/// <see cref="IntranetAD.Security.AdminGuard"/> AVANT d'appeler les méthodes de modification.
/// </summary>
public sealed class DirectoryService(LdapConnectionFactory factory, IOptions<LdapOptions> options, ILogger<DirectoryService> log)
{
    private const string InChain = "1.2.840.113556.1.4.1941";
    private const int UacAccountDisable = 0x2;
    private const int UacNormalAccount = 0x200;
    private const int ComputedLockout = 0x10;
    private const int UacDontExpirePassword = 0x10000;
    private const string UserFilter = "(&(objectCategory=person)(objectClass=user))";

    private static readonly string[] UserAttributes =
    [
        "sAMAccountName", "userPrincipalName", "cn", "givenName", "sn", "displayName", "mail",
        "telephoneNumber", "wWWHomePage", "streetAddress", "description", "memberOf",
        "userAccountControl", "lockoutTime", "accountExpires", "pwdLastSet", "adminCount",
        "lastLogonTimestamp", "whenCreated", "objectSid", "primaryGroupID",
    ];

    private static readonly string[] GroupAttributes =
        ["cn", "sAMAccountName", "description", "groupType", "adminCount", "objectSid", "isCriticalSystemObject"];

    private static readonly string[] MemberAttributes =
        ["objectClass", "sAMAccountName", "cn", "displayName", "name", "primaryGroupID", "userAccountControl"];

    /// <summary>Cache SID de groupe → DN (les groupes principaux sont peu nombreux et changent rarement).</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string? Dn, DateTimeOffset Expires)> _groupBySid = new();

    /// <summary>Attributs modifiables via le portail (liste blanche).</summary>
    public static readonly IReadOnlySet<string> EditableAttributes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "givenName", "sn", "displayName", "mail", "telephoneNumber", "wWWHomePage", "streetAddress", "description",
    };

    private readonly LdapOptions _o = options.Value;

    public LdapOptions Options => _o;

    // =====================================================================
    // Authentification
    // =====================================================================

    public AuthResult Authenticate(string login, string password)
    {
        // Un mot de passe vide provoquerait un bind "non authentifié" qui RÉUSSIT : refus explicite.
        if (string.IsNullOrEmpty(password) || !InputRules.IsValidLogin(login))
            return AuthResult.Fail;

        var user = Execute(c => FindUserByLogin(c, login));
        if (user is null) return AuthResult.Fail;

        // Le compte de service (mot de passe stocké dans la configuration) ne doit jamais ouvrir de session.
        if (LdapSyntax.SameDn(user.Dn, _o.BindDn))
        {
            log.LogWarning("Tentative de connexion au portail avec le compte de service {Dn} : refusée.", user.Dn);
            return AuthResult.Fail;
        }

        try
        {
            using var _ = factory.Create(new NetworkCredential(user.Dn, password));
            return AuthResult.Ok(user);
        }
        catch (LdapException ex) when (ex.ErrorCode == 49)
        {
            // AD ne renvoie 773 (changement imposé) / 532 (expiré) que si le mot de passe est correct.
            var data = LdapSyntax.ExtractAdDataCode(ex.ServerErrorMessage);
            return data is "773" or "532" ? AuthResult.MustChange(user) : AuthResult.Fail;
        }
        catch (LdapException ex)
        {
            log.LogError(ex, "Bind utilisateur impossible (code {Code})", ex.ErrorCode);
            throw new DirectoryOperationFailedException(DirectoryErrors.Describe(ex), ex);
        }
    }

    /// <summary>
    /// Accepte aussi la forme Windows « DOMAINE\utilisateur » (exemple\jean, exemple.local\jean) et la ramène à « jean ».
    /// Un préfixe d'un autre domaine est laissé tel quel : la connexion échouera.
    /// </summary>
    public string NormalizeLogin(string? login)
    {
        var l = (login ?? "").Trim();
        var i = l.IndexOf('\\');
        if (i <= 0 || i == l.Length - 1) return l;

        var prefix = l[..i];
        var dns = string.Join(".", LdapSyntax.SplitDn(_o.RootDn)
            .Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .Select(LdapSyntax.FirstValue));
        var shortName = dns.Split('.')[0];
        return prefix.Equals(dns, StringComparison.OrdinalIgnoreCase) || prefix.Equals(shortName, StringComparison.OrdinalIgnoreCase)
            ? l[(i + 1)..]
            : l;
    }

    /// <summary>
    /// Vérifie que <paramref name="userDn"/> est membre (récursivement) d'au moins un des groupes.
    /// </summary>
    public bool IsMemberOfAny(string userDn, IEnumerable<string> groupDns)
    {
        var clauses = string.Concat(groupDns
            .Where(g => !string.IsNullOrWhiteSpace(g))
            .Select(g => $"(memberOf:{InChain}:={LdapSyntax.EscapeFilter(g.Trim())})"));
        if (clauses.Length == 0 || string.IsNullOrWhiteSpace(userDn)) return false;

        return Execute(c => ReadEntry(c, userDn, $"(|{clauses})", ["distinguishedName"]) is not null);
    }

    // =====================================================================
    // Lecture utilisateurs
    // =====================================================================

    public AdUser? GetUserByDn(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || !LdapSyntax.LooksLikeDn(dn)) return null;
        return Execute(c => ReadUser(c, dn));
    }

    public AdUser? FindUserBySam(string? sam)
    {
        if (string.IsNullOrWhiteSpace(sam) || !InputRules.IsValidLogin(sam) || sam.Contains('@')) return null;
        return Execute(c =>
        {
            var entry = SearchSingle(c, _o.RootDn, $"(&{UserFilter}(sAMAccountName={LdapSyntax.EscapeFilter(sam)}))");
            return entry is null ? null : ReadUser(c, entry.DistinguishedName);
        });
    }

    public PagedResult<AdUser> SearchUsers(string? query, UserStateFilter state, int page, int pageSize)
    {
        var sb = new StringBuilder("(&").Append(UserFilter);
        if (LdapSyntax.ContainsPattern(query) is { } v)
        {
            sb.Append("(|")
              .Append($"(sAMAccountName={v})(userPrincipalName={v})(givenName={v})(sn={v})")
              .Append($"(displayName={v})(mail={v})(description={v})(telephoneNumber={v})")
              .Append(')');
        }
        sb.Append(state switch
        {
            UserStateFilter.Enabled => "(!(userAccountControl:1.2.840.113556.1.4.803:=2))",
            UserStateFilter.Disabled => "(userAccountControl:1.2.840.113556.1.4.803:=2)",
            UserStateFilter.Locked => "(lockoutTime>=1)",
            _ => "",
        });
        sb.Append(')');

        var entries = Execute(c => Search(c, _o.ManagedBaseDn, sb.ToString(), SearchScope.Subtree, UserAttributes, _o.MaxResults));
        var users = entries.Select(MapUser).OrderBy(u => u.Sam, StringComparer.OrdinalIgnoreCase).ToList();
        return PagedResult.Create(users, page, pageSize, truncated: entries.Count >= _o.MaxResults);
    }

    /// <summary>
    /// Vue d'ensemble des comptes du périmètre géré (tableau de bord), en une seule recherche.
    /// Verrouillage et expiration du mot de passe d'après les attributs calculés par l'AD
    /// (msDS-User-Account-Control-Computed, msDS-UserPasswordExpiryTimeComputed) : stratégie de mot de passe
    /// du domaine et stratégies affinées (PSO) prises en compte, déverrouillage automatique compris.
    /// </summary>
    public (IReadOnlyList<AccountHealth> Accounts, bool Truncated) GetAccountOverview()
    {
        string[] attrs =
        [
            "sAMAccountName", "displayName", "givenName", "sn", "userAccountControl", "lockoutTime", "accountExpires",
            "pwdLastSet", "lastLogonTimestamp", "whenCreated", "adminCount",
            "msDS-User-Account-Control-Computed", "msDS-UserPasswordExpiryTimeComputed",
        ];
        var entries = Execute(c => Search(c, _o.ManagedBaseDn, UserFilter, SearchScope.Subtree, attrs, _o.MaxResults));
        var list = entries.Select(e =>
        {
            var uac = ParseInt(Str(e, "userAccountControl")) ?? 0;
            var computed = ParseInt(Str(e, "msDS-User-Account-Control-Computed"));
            var neverExpires = (uac & UacDontExpirePassword) != 0;
            var given = Str(e, "givenName");
            var sn = Str(e, "sn");
            var display = Str(e, "displayName");
            var sam = Str(e, "sAMAccountName") ?? "";
            return new AccountHealth(
                e.DistinguishedName,
                sam,
                !string.IsNullOrWhiteSpace(display) ? display! : $"{given} {sn}".Trim() is { Length: > 0 } full ? full : sam,
                (uac & UacAccountDisable) != 0,
                computed is { } cc ? (cc & ComputedLockout) != 0 : (ParseLong(Str(e, "lockoutTime")) ?? 0) > 0,
                Str(e, "adminCount") == "1",
                Str(e, "pwdLastSet") == "0",
                neverExpires,
                FromFileTime(Str(e, "accountExpires")),
                neverExpires ? null : FromFileTime(Str(e, "msDS-UserPasswordExpiryTimeComputed")),
                FromFileTime(Str(e, "lastLogonTimestamp")),
                FromGeneralizedTime(Str(e, "whenCreated")));
        }).ToList();
        return (list, entries.Count >= _o.MaxResults);
    }

    // =====================================================================
    // Modifications utilisateurs
    // =====================================================================

    /// <summary>Remplace des attributs ; une valeur vide supprime l'attribut.</summary>
    public void UpdateAttributes(string dn, IReadOnlyDictionary<string, string?> changes)
    {
        if (changes.Count == 0) return;
        foreach (var name in changes.Keys)
        {
            if (!EditableAttributes.Contains(name))
                throw new ArgumentException($"Attribut non modifiable : {name}", nameof(changes));
        }

        var mods = changes
            .Select(kv => string.IsNullOrWhiteSpace(kv.Value) ? Replace(kv.Key) : Replace(kv.Key, kv.Value.Trim()))
            .ToArray();
        Execute(c => c.SendRequest(new ModifyRequest(dn, mods)));
    }

    /// <summary>
    /// Changement de mot de passe "par l'utilisateur" : AD vérifie l'ancien mot de passe et applique
    /// l'historique / l'âge minimum. Effectué via le compte de service (droit "Modifier le mot de passe").
    /// </summary>
    public void ChangeOwnPassword(string dn, string currentPassword, string newPassword)
    {
        var remove = new DirectoryAttributeModification { Name = "unicodePwd", Operation = DirectoryAttributeOperation.Delete };
        remove.Add(EncodePassword(currentPassword));
        var add = new DirectoryAttributeModification { Name = "unicodePwd", Operation = DirectoryAttributeOperation.Add };
        add.Add(EncodePassword(newPassword));
        Execute(c => c.SendRequest(new ModifyRequest(dn, remove, add)));
    }

    /// <summary>Réinitialisation administrative.</summary>
    public void ResetPassword(string dn, string newPassword, bool mustChangeAtNextLogon)
    {
        var pwd = new DirectoryAttributeModification { Name = "unicodePwd", Operation = DirectoryAttributeOperation.Replace };
        pwd.Add(EncodePassword(newPassword));
        // pwdLastSet : 0 = changement imposé, -1 = "maintenant" (lève une éventuelle obligation).
        var pls = Replace("pwdLastSet", mustChangeAtNextLogon ? "0" : "-1");
        Execute(c => c.SendRequest(new ModifyRequest(dn, pwd, pls)));
    }

    public void SetEnabled(string dn, bool enabled)
    {
        Execute(c =>
        {
            var entry = ReadEntry(c, dn, "(objectClass=user)", ["userAccountControl"])
                ?? throw new DirectoryOperationFailedException("Utilisateur introuvable.");
            var uac = ParseInt(Str(entry, "userAccountControl")) ?? UacNormalAccount;
            var updated = enabled ? uac & ~UacAccountDisable : uac | UacAccountDisable;
            if (updated != uac)
                c.SendRequest(new ModifyRequest(dn, Replace("userAccountControl", updated.ToString(CultureInfo.InvariantCulture))));
        });
    }

    public void Unlock(string dn) => Execute(c => c.SendRequest(new ModifyRequest(dn, Replace("lockoutTime", "0"))));

    /// <summary>null = n'expire jamais.</summary>
    public void SetAccountExpiration(string dn, DateTimeOffset? expires)
    {
        var value = expires is { } e ? e.ToFileTime().ToString(CultureInfo.InvariantCulture) : "0";
        Execute(c => c.SendRequest(new ModifyRequest(dn, Replace("accountExpires", value))));
    }

    public string CreateUser(NewUserRequest r)
    {
        var dn = $"CN={LdapSyntax.EscapeDnValue(r.Cn)},{r.ContainerDn}";
        var attrs = new List<DirectoryAttribute>
        {
            new("objectClass", new object[] { "top", "person", "organizationalPerson", "user" }),
            new("sAMAccountName", r.Sam),
            new("userPrincipalName", r.Upn),
            new("displayName", r.Cn),
            new("unicodePwd", EncodePassword(r.Password)),
            new("userAccountControl", (r.Enabled ? UacNormalAccount : UacNormalAccount | UacAccountDisable).ToString(CultureInfo.InvariantCulture)),
        };
        if (!string.IsNullOrWhiteSpace(r.GivenName)) attrs.Add(new("givenName", r.GivenName.Trim()));
        if (!string.IsNullOrWhiteSpace(r.Sn)) attrs.Add(new("sn", r.Sn.Trim()));
        if (!string.IsNullOrWhiteSpace(r.Mail)) attrs.Add(new("mail", r.Mail.Trim()));
        if (!string.IsNullOrWhiteSpace(r.Description)) attrs.Add(new("description", r.Description.Trim()));
        if (r.Expires is { } exp) attrs.Add(new("accountExpires", exp.ToFileTime().ToString(CultureInfo.InvariantCulture)));

        Execute(c =>
        {
            c.SendRequest(new AddRequest(dn, attrs.ToArray()));
            if (r.MustChangePassword)
                c.SendRequest(new ModifyRequest(dn, Replace("pwdLastSet", "0")));
        });
        return dn;
    }

    public string RenameCn(string dn, string newCn)
    {
        var parent = LdapSyntax.Parent(dn);
        var newRdn = "CN=" + LdapSyntax.EscapeDnValue(newCn);
        Execute(c => c.SendRequest(new ModifyDNRequest(dn, parent, newRdn) { DeleteOldRdn = true }));
        return $"{newRdn},{parent}";
    }

    public string Move(string dn, string newParentDn)
    {
        var rdn = LdapSyntax.Rdn(dn);
        Execute(c => c.SendRequest(new ModifyDNRequest(dn, newParentDn, rdn) { DeleteOldRdn = true }));
        return $"{rdn},{newParentDn}";
    }

    /// <summary>Suppression d'un objet feuille (utilisateur, groupe, OU vide).</summary>
    public void Delete(string dn) => Execute(c => c.SendRequest(new DeleteRequest(dn)));

    // =====================================================================
    // Groupes
    // =====================================================================

    public PagedResult<AdGroup> SearchGroups(string? query, string baseDn, int page, int pageSize)
    {
        var filter = LdapSyntax.ContainsPattern(query) is { } v
            ? $"(&(objectCategory=group)(|(cn={v})(sAMAccountName={v})(description={v})))"
            : "(objectCategory=group)";

        var entries = Execute(c => Search(c, baseDn, filter, SearchScope.Subtree, GroupAttributes, _o.MaxResults));
        var groups = entries.Select(MapGroup).OrderBy(g => g.Cn, StringComparer.OrdinalIgnoreCase).ToList();
        return PagedResult.Create(groups, page, pageSize, truncated: entries.Count >= _o.MaxResults);
    }

    public AdGroup? GetGroupByDn(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || !LdapSyntax.LooksLikeDn(dn)) return null;
        return Execute(c => ReadEntry(c, dn, "(objectCategory=group)", GroupAttributes) is { } e ? MapGroup(e) : null);
    }

    public string CreateGroup(string containerDn, string cn, string sam, string? description, GroupScope scope, bool security)
    {
        var dn = $"CN={LdapSyntax.EscapeDnValue(cn)},{containerDn}";
        var groupType = scope switch
        {
            GroupScope.DomainLocal => 0x4,
            GroupScope.Universal => 0x8,
            _ => 0x2,
        };
        if (security) groupType |= unchecked((int)0x80000000);

        var attrs = new List<DirectoryAttribute>
        {
            new("objectClass", new object[] { "top", "group" }),
            new("sAMAccountName", sam),
            new("groupType", groupType.ToString(CultureInfo.InvariantCulture)),
        };
        if (!string.IsNullOrWhiteSpace(description)) attrs.Add(new("description", description.Trim()));

        Execute(c => c.SendRequest(new AddRequest(dn, attrs.ToArray())));
        return dn;
    }

    public void AddMember(string groupDn, string memberDn)
    {
        var mod = new DirectoryAttributeModification { Name = "member", Operation = DirectoryAttributeOperation.Add };
        mod.Add(memberDn);
        Execute(c => c.SendRequest(new ModifyRequest(groupDn, mod)));
    }

    public void RemoveMember(string groupDn, string memberDn)
    {
        var mod = new DirectoryAttributeModification { Name = "member", Operation = DirectoryAttributeOperation.Delete };
        mod.Add(memberDn);
        Execute(c => c.SendRequest(new ModifyRequest(groupDn, mod)));
    }

    /// <summary>Plusieurs groupes à partir de leurs DN (pour afficher le type de chaque groupe d'un compte).</summary>
    public IReadOnlyList<AdGroup> GetGroupsByDns(IEnumerable<string> dns)
    {
        var list = dns.Where(LdapSyntax.LooksLikeDn).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (list.Count == 0) return [];
        return Execute(c =>
        {
            var result = new List<AdGroup>();
            foreach (var chunk in list.Chunk(40))
            {
                var filter = "(&(objectCategory=group)(|" + string.Concat(chunk.Select(d => $"(distinguishedName={LdapSyntax.EscapeFilter(d)})")) + "))";
                result.AddRange(Search(c, _o.RootDn, filter, SearchScope.Subtree, GroupAttributes, chunk.Length).Select(MapGroup));
            }
            return result;
        });
    }

    /// <summary>
    /// Change le groupe principal d'un compte. Conditions vérifiées par l'appelant : le compte est membre DIRECT du
    /// groupe, et le groupe est un groupe de sécurité global ou universel du même domaine.
    /// L'AD ajoute alors automatiquement le compte comme membre normal de son ancien groupe principal.
    /// </summary>
    public void SetPrimaryGroup(string userDn, int rid) =>
        Execute(c => c.SendRequest(new ModifyRequest(userDn, Replace("primaryGroupID", rid.ToString(CultureInfo.InvariantCulture)))));

    /// <summary>
    /// Membres d'un groupe : membres directs (attribut member, via le lien inverse memberOf) ET comptes dont c'est le
    /// groupe principal (primaryGroupID), que l'attribut member ne contient jamais.
    /// </summary>
    public PagedResult<AdMember> GetGroupMembers(AdGroup group, string? query, int page, int pageSize)
    {
        var clauses = $"(memberOf={LdapSyntax.EscapeFilter(group.Dn)})";
        if (!group.IsBuiltin && group.Rid is { } rid) clauses += $"(primaryGroupID={rid})";
        var filter = $"(|{clauses})";

        var entries = Execute(c => Search(c, _o.RootDn, filter, SearchScope.Subtree, MemberAttributes, _o.MaxResults));
        var members = entries.Select(e => MapMember(e, group.IsBuiltin ? null : group.Rid));

        var q = query?.Trim();
        if (!string.IsNullOrEmpty(q) && q != "*")
        {
            members = members.Where(m =>
                m.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                || (m.Sam?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        var list = members
            .OrderBy(m => m.Kind == "user" ? 0 : 1)
            .ThenBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return PagedResult.Create(list, page, pageSize, truncated: entries.Count >= _o.MaxResults);
    }

    private string? ResolvePrimaryGroupDn(LdapConnection c, AdUser user)
    {
        if (user.Sid is not { } sid || user.PrimaryGroupId <= 0 || sid.LastIndexOf('-') is not (> 0 and var cut)) return null;
        var groupSid = $"{sid[..cut]}-{user.PrimaryGroupId}";

        if (_groupBySid.TryGetValue(groupSid, out var cached) && cached.Expires > DateTimeOffset.UtcNow) return cached.Dn;

        // L'AD accepte la forme texte d'un SID dans un filtre sur objectSid.
        var entry = Search(c, _o.RootDn, $"(&(objectCategory=group)(objectSid={groupSid}))", SearchScope.Subtree, ["distinguishedName"], 1)
            .FirstOrDefault();
        var dn = entry?.DistinguishedName;
        _groupBySid[groupSid] = (dn, DateTimeOffset.UtcNow.AddMinutes(10));
        return dn;
    }

    private static AdMember MapMember(SearchResultEntry e, int? primaryRid)
    {
        var classes = Strs(e, "objectClass");
        bool Has(string cls) => classes.Contains(cls, StringComparer.OrdinalIgnoreCase);
        // Un ordinateur a aussi la classe « user » : tester computer en premier.
        var kind = Has("computer") ? "computer" : Has("user") ? "user" : Has("group") ? "group" : Has("foreignSecurityPrincipal") ? "foreign" : "other";
        var name = Str(e, "displayName") ?? Str(e, "name") ?? Str(e, "cn") ?? LdapSyntax.FirstValue(e.DistinguishedName);
        var viaPrimary = primaryRid is { } r && ParseInt(Str(e, "primaryGroupID")) == r;
        var disabled = ((ParseInt(Str(e, "userAccountControl")) ?? 0) & UacAccountDisable) != 0;
        return new AdMember(e.DistinguishedName, name, Str(e, "sAMAccountName"), kind, viaPrimary, disabled);
    }

    // =====================================================================
    // Ordinateurs
    // =====================================================================

    private const string ComputerFilter = "(objectCategory=computer)";
    private const int UacServerTrust = 0x2000;   // contrôleur de domaine
    private const int UacPartialSecrets = 0x4000000; // contrôleur de domaine en lecture seule (RODC)

    private static readonly string[] ComputerAttributes =
    [
        "cn", "sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion", "description",
        "managedBy", "lastLogonTimestamp", "userAccountControl", "whenCreated", "primaryGroupID", "isCriticalSystemObject",
    ];

    public PagedResult<AdComputer> SearchComputers(string? query, string? containerDn, ComputerStateFilter state,
        int inactiveDays, int page, int pageSize)
    {
        var sb = new StringBuilder("(&").Append(ComputerFilter);
        if (LdapSyntax.ContainsPattern(query) is { } v)
            sb.Append($"(|(cn={v})(dNSHostName={v})(description={v})(operatingSystem={v}))");
        sb.Append(state switch
        {
            ComputerStateFilter.Assigned => "(managedBy=*)",
            ComputerStateFilter.Unassigned => "(!(managedBy=*))",
            ComputerStateFilter.Disabled => "(userAccountControl:1.2.840.113556.1.4.803:=2)",
            ComputerStateFilter.Inactive =>
                $"(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(!(lastLogonTimestamp=*))(lastLogonTimestamp<={DateTimeOffset.UtcNow.AddDays(-inactiveDays).ToFileTime()}))",
            _ => "",
        });
        sb.Append(')');

        var searchBase = !string.IsNullOrWhiteSpace(containerDn) && LdapSyntax.IsSameOrUnder(containerDn, _o.RootDn)
            ? containerDn
            : _o.EffectiveComputerBase;
        var entries = Execute(c => Search(c, searchBase, sb.ToString(), SearchScope.Subtree, ComputerAttributes, _o.MaxResults));
        var list = entries.Select(MapComputer).OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToList();
        return PagedResult.Create(list, page, pageSize, truncated: entries.Count >= _o.MaxResults);
    }

    /// <summary>Conteneurs (OU, CN=Computers…) qui contiennent au moins un ordinateur : liste du filtre.</summary>
    public IReadOnlyList<string> ListComputerContainers()
    {
        var entries = Execute(c => Search(c, _o.EffectiveComputerBase, ComputerFilter, SearchScope.Subtree, ["cn"], _o.MaxResults));
        return entries.Select(e => LdapSyntax.Parent(e.DistinguishedName))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(LdapSyntax.TreeSortKey, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Ordinateur par son nom (sAMAccountName = NOM$).</summary>
    public AdComputer? FindComputer(string? name)
    {
        var n = (name ?? "").Trim().TrimEnd('$');
        if (!InputRules.IsValidComputerName(n)) return null;
        return Execute(c =>
        {
            var found = Search(c, _o.RootDn, $"(&{ComputerFilter}(sAMAccountName={LdapSyntax.EscapeFilter(n + "$")}))",
                SearchScope.Subtree, ComputerAttributes, 2);
            return found.Count == 1 ? MapComputer(found[0]) : null;
        });
    }

    /// <summary>Ordinateurs dont le compte est le gestionnaire (attribut « Géré par »).</summary>
    public IReadOnlyList<AdComputer> GetComputersManagedBy(string userDn)
    {
        if (string.IsNullOrWhiteSpace(userDn)) return [];
        var entries = Execute(c => Search(c, _o.RootDn, $"(&{ComputerFilter}(managedBy={LdapSyntax.EscapeFilter(userDn)}))",
            SearchScope.Subtree, ComputerAttributes, 200));
        return entries.Select(MapComputer).OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>« Géré par » : DN d'un compte, ou null pour retirer l'attribution.</summary>
    public void SetComputerManager(string computerDn, string? userDn) =>
        Execute(c => c.SendRequest(new ModifyRequest(computerDn,
            string.IsNullOrWhiteSpace(userDn) ? Replace("managedBy") : Replace("managedBy", userDn))));

    /// <summary>Identifiant et nom affiché des comptes désignés par ces DN (comptes introuvables omis).</summary>
    public IReadOnlyDictionary<string, AdUserRef> GetUserRefs(IEnumerable<string?> dns)
    {
        var map = new Dictionary<string, AdUserRef>(StringComparer.OrdinalIgnoreCase);
        var list = dns.Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var chunk in list.Chunk(40))
        {
            var filter = "(&" + UserFilter + "(|" + string.Concat(chunk.Select(d => $"(distinguishedName={LdapSyntax.EscapeFilter(d)})")) + "))";
            var entries = Execute(c => Search(c, _o.RootDn, filter, SearchScope.Subtree,
                ["sAMAccountName", "displayName", "givenName", "sn"], chunk.Length));
            foreach (var e in entries)
            {
                var sam = Str(e, "sAMAccountName") ?? "";
                var label = Str(e, "displayName") is { Length: > 0 } dn ? dn
                    : $"{Str(e, "givenName")} {Str(e, "sn")}".Trim() is { Length: > 0 } full ? full : sam;
                map[e.DistinguishedName] = new AdUserRef(e.DistinguishedName, sam, label);
            }
        }
        return map;
    }

    private static AdComputer MapComputer(SearchResultEntry e)
    {
        var uac = ParseInt(Str(e, "userAccountControl")) ?? 0;
        var pg = ParseInt(Str(e, "primaryGroupID")) ?? 0;
        var sam = Str(e, "sAMAccountName") ?? "";
        return new AdComputer(
            e.DistinguishedName,
            Str(e, "cn") ?? sam.TrimEnd('$'),
            Str(e, "dNSHostName"),
            Str(e, "operatingSystem"),
            Str(e, "operatingSystemVersion"),
            Str(e, "description"),
            Str(e, "managedBy"),
            (uac & UacAccountDisable) != 0,
            (uac & UacServerTrust) != 0 || (uac & UacPartialSecrets) != 0 || pg is 516 or 521,
            string.Equals(Str(e, "isCriticalSystemObject"), "TRUE", StringComparison.OrdinalIgnoreCase),
            FromFileTime(Str(e, "lastLogonTimestamp")),
            FromGeneralizedTime(Str(e, "whenCreated")));
    }

    // =====================================================================
    // OU / conteneurs
    // =====================================================================

    /// <summary>OU et conteneurs du périmètre géré, triés en arbre.</summary>
    public IReadOnlyList<AdContainer> ListContainers(bool includeProtection)
    {
        string[] attrs = includeProtection
            ? ["name", "description", "objectClass", "nTSecurityDescriptor"]
            : ["name", "description", "objectClass"];
        DirectoryControl[] controls = includeProtection ? [new SecurityDescriptorFlagControl(SecurityMasks.Dacl)] : [];

        var entries = Execute(c => Search(c, _o.ManagedBaseDn,
            "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=domainDNS))",
            SearchScope.Subtree, attrs, _o.MaxResults, controls));

        var baseDepth = LdapSyntax.Depth(_o.ManagedBaseDn);
        return entries
            .Select(e => MapContainer(e, baseDepth, includeProtection))
            .OrderBy(x => LdapSyntax.TreeSortKey(x.Dn), StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>DN canonique d'un conteneur existant (OU, container ou domaine), sinon null.</summary>
    public string? GetContainerDn(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || !LdapSyntax.LooksLikeDn(dn)) return null;
        return Execute(c => ReadEntry(c, dn,
            "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=domainDNS))",
            ["distinguishedName"])?.DistinguishedName);
    }

    public AdContainer? GetOu(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || !LdapSyntax.LooksLikeDn(dn)) return null;
        var baseDepth = LdapSyntax.Depth(_o.ManagedBaseDn);
        return Execute(c => ReadEntry(c, dn, "(objectClass=organizationalUnit)",
            ["name", "description", "objectClass", "nTSecurityDescriptor"],
            new SecurityDescriptorFlagControl(SecurityMasks.Dacl)) is { } e
            ? MapContainer(e, baseDepth, includeProtection: true)
            : null);
    }

    public string CreateOu(string parentDn, string name, string? description, bool protect)
    {
        var dn = $"OU={LdapSyntax.EscapeDnValue(name)},{parentDn}";
        var attrs = new List<DirectoryAttribute> { new("objectClass", new object[] { "top", "organizationalUnit" }) };
        if (!string.IsNullOrWhiteSpace(description)) attrs.Add(new("description", description.Trim()));

        Execute(c =>
        {
            c.SendRequest(new AddRequest(dn, attrs.ToArray()));
            if (protect) SetProtection(c, dn, true);
        });
        return dn;
    }

    /// <summary>Description, protection, renommage et/ou déplacement. Retourne le DN final.</summary>
    public string UpdateOu(UpdateOuRequest r)
    {
        return Execute(c =>
        {
            var dn = r.Dn;
            if (r.Description is not null)
            {
                var mod = r.Description.Length == 0 ? Replace("description") : Replace("description", r.Description.Trim());
                c.SendRequest(new ModifyRequest(dn, mod));
            }

            var wasProtected = ReadProtection(c, dn);
            var current = wasProtected;
            var renaming = !string.IsNullOrWhiteSpace(r.NewName);
            var moving = !string.IsNullOrWhiteSpace(r.NewParentDn) && !LdapSyntax.SameDn(LdapSyntax.Parent(dn), r.NewParentDn);

            if (renaming || moving)
            {
                // Une OU protégée ne peut pas être déplacée : on lève la protection le temps de l'opération.
                if (wasProtected)
                {
                    SetProtection(c, dn, false);
                    current = false;
                }
                var newRdn = renaming ? "OU=" + LdapSyntax.EscapeDnValue(r.NewName!) : LdapSyntax.Rdn(dn);
                var parent = moving ? r.NewParentDn! : LdapSyntax.Parent(dn);
                try
                {
                    c.SendRequest(new ModifyDNRequest(dn, parent, newRdn) { DeleteOldRdn = true });
                    dn = $"{newRdn},{parent}";
                }
                catch
                {
                    if (wasProtected) TryRestoreProtection(c, dn);
                    throw;
                }
            }

            var target = r.Protect ?? wasProtected;
            if (target != current) SetProtection(c, dn, target);
            return dn;
        });
    }

    public void SetOuProtection(string dn, bool protect) => Execute(c => SetProtection(c, dn, protect));

    // =====================================================================
    // Diagnostic
    // =====================================================================

    public void TestServiceBind() => Execute(_ => { });

    // =====================================================================
    // Interne
    // =====================================================================

    private T Execute<T>(Func<LdapConnection, T> action)
    {
        try
        {
            using var conn = factory.CreateServiceConnection();
            return action(conn);
        }
        catch (DirectoryOperationException ex)
        {
            log.LogWarning("Opération LDAP refusée : {Code} {Message}", ex.Response?.ResultCode, ex.Response?.ErrorMessage);
            throw new DirectoryOperationFailedException(DirectoryErrors.Describe(ex), ex);
        }
        catch (LdapException ex)
        {
            log.LogError(ex, "Erreur LDAP {Code} : {Message}", ex.ErrorCode, ex.ServerErrorMessage);
            throw new DirectoryOperationFailedException(DirectoryErrors.Describe(ex), ex);
        }
    }

    private void Execute(Action<LdapConnection> action) => Execute<bool>(c =>
    {
        action(c);
        return true;
    });

    private AdUser? FindUserByLogin(LdapConnection c, string login)
    {
        var attr = login.Contains('@') ? "userPrincipalName" : "sAMAccountName";
        var entry = SearchSingle(c, _o.EffectiveUserSearchBase, $"(&{UserFilter}({attr}={LdapSyntax.EscapeFilter(login)}))");
        return entry is null ? null : ReadUser(c, entry.DistinguishedName);
    }

    private AdUser? ReadUser(LdapConnection c, string dn)
    {
        // msDS-User-Account-Control-Computed n'est calculé que pour une lecture "base" : verrouillage fiable.
        var entry = ReadEntry(c, dn, UserFilter, [.. UserAttributes, "msDS-User-Account-Control-Computed"]);
        if (entry is null) return null;
        var user = MapUser(entry);
        user.PrimaryGroupDn = ResolvePrimaryGroupDn(c, user);
        return user;
    }

    private SearchResultEntry? SearchSingle(LdapConnection c, string baseDn, string filter)
    {
        var results = Search(c, baseDn, filter, SearchScope.Subtree, ["distinguishedName"], 2);
        if (results.Count > 1)
        {
            log.LogWarning("Recherche ambiguë ({Count} résultats) pour {Filter}", results.Count, filter);
            return null;
        }
        return results.FirstOrDefault();
    }

    private static SearchResultEntry? ReadEntry(LdapConnection c, string dn, string filter, string[] attributes, params DirectoryControl[] controls)
    {
        var req = new SearchRequest(dn, filter, SearchScope.Base, attributes);
        foreach (var ctl in controls) req.Controls.Add(ctl);
        try
        {
            var resp = (SearchResponse)c.SendRequest(req);
            return resp.Entries.Count > 0 ? resp.Entries[0] : null;
        }
        catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject)
        {
            return null;
        }
    }

    private static List<SearchResultEntry> Search(LdapConnection c, string baseDn, string filter, SearchScope scope,
        string[] attributes, int max, params DirectoryControl[] controls)
    {
        var results = new List<SearchResultEntry>();
        var req = new SearchRequest(baseDn, filter, scope, attributes);
        var paging = new PageResultRequestControl(Math.Clamp(max, 1, 500));
        req.Controls.Add(paging);
        foreach (var ctl in controls) req.Controls.Add(ctl);

        while (true)
        {
            var resp = (SearchResponse)c.SendRequest(req);
            foreach (SearchResultEntry e in resp.Entries)
            {
                results.Add(e);
                if (results.Count >= max) return results;
            }

            var cookie = resp.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
            if (cookie is null || cookie.Length == 0) return results;
            paging.Cookie = cookie;
        }
    }

    private static bool ReadProtection(LdapConnection c, string dn)
    {
        if (!OperatingSystem.IsWindows()) return false;
        var sd = ReadSecurityDescriptor(c, dn);
        return sd is not null && OuProtection.IsProtected(sd);
    }

    private static void SetProtection(LdapConnection c, string dn, bool protect)
    {
        if (!OperatingSystem.IsWindows())
            throw new DirectoryOperationFailedException("La protection des OU n'est disponible que sur un serveur Windows.");

        var sd = ReadSecurityDescriptor(c, dn)
            ?? throw new DirectoryOperationFailedException("Impossible de lire les permissions de l'OU (droit READ_CONTROL manquant ?).");
        var updated = OuProtection.Apply(sd, protect);
        if (updated is null) return;

        var mod = new DirectoryAttributeModification { Name = "nTSecurityDescriptor", Operation = DirectoryAttributeOperation.Replace };
        mod.Add(updated);
        var req = new ModifyRequest(dn, mod);
        req.Controls.Add(new SecurityDescriptorFlagControl(SecurityMasks.Dacl));
        c.SendRequest(req);
    }

    private void TryRestoreProtection(LdapConnection c, string dn)
    {
        try { SetProtection(c, dn, true); }
        catch (Exception ex) { log.LogError(ex, "Protection de l'OU {Dn} non restaurée après échec", dn); }
    }

    private static byte[]? ReadSecurityDescriptor(LdapConnection c, string dn)
    {
        var entry = ReadEntry(c, dn, "(objectClass=*)", ["nTSecurityDescriptor"], new SecurityDescriptorFlagControl(SecurityMasks.Dacl));
        return entry is null ? null : Bytes(entry, "nTSecurityDescriptor");
    }

    private static AdUser MapUser(SearchResultEntry e)
    {
        var uac = ParseInt(Str(e, "userAccountControl")) ?? 0;
        var computed = ParseInt(Str(e, "msDS-User-Account-Control-Computed"));
        var lockoutTime = ParseLong(Str(e, "lockoutTime")) ?? 0;
        var pwdLastSet = Str(e, "pwdLastSet");

        return new AdUser
        {
            Dn = e.DistinguishedName,
            Sam = Str(e, "sAMAccountName") ?? "",
            Upn = Str(e, "userPrincipalName"),
            Cn = Str(e, "cn"),
            GivenName = Str(e, "givenName"),
            Sn = Str(e, "sn"),
            DisplayName = Str(e, "displayName"),
            Mail = Str(e, "mail"),
            Telephone = Str(e, "telephoneNumber"),
            HomePage = Str(e, "wWWHomePage"),
            StreetAddress = Str(e, "streetAddress"),
            Description = Str(e, "description"),
            MemberOf = Strs(e, "memberOf"),
            Sid = LdapSyntax.SidToString(Bytes(e, "objectSid")),
            PrimaryGroupId = ParseInt(Str(e, "primaryGroupID")) ?? 0,
            Disabled = (uac & UacAccountDisable) != 0,
            LockedOut = computed is { } cc ? (cc & ComputedLockout) != 0 : lockoutTime > 0,
            MustChangePassword = pwdLastSet == "0",
            IsPrivileged = Str(e, "adminCount") == "1",
            AccountExpires = FromFileTime(Str(e, "accountExpires")),
            PasswordLastSet = FromFileTime(pwdLastSet),
            LastLogon = FromFileTime(Str(e, "lastLogonTimestamp")),
            Created = FromGeneralizedTime(Str(e, "whenCreated")),
        };
    }

    private static AdGroup MapGroup(SearchResultEntry e) => new(
        e.DistinguishedName,
        Str(e, "cn") ?? LdapSyntax.FirstValue(e.DistinguishedName),
        Str(e, "sAMAccountName"),
        Str(e, "description"),
        ParseInt(Str(e, "groupType")) ?? 0,
        Str(e, "adminCount") == "1",
        LdapSyntax.SidToString(Bytes(e, "objectSid")),
        string.Equals(Str(e, "isCriticalSystemObject"), "TRUE", StringComparison.OrdinalIgnoreCase));

    private static AdContainer MapContainer(SearchResultEntry e, int baseDepth, bool includeProtection)
    {
        var classes = Strs(e, "objectClass");
        var kind = classes.Contains("organizationalUnit", StringComparer.OrdinalIgnoreCase) ? "ou"
            : classes.Contains("domainDNS", StringComparer.OrdinalIgnoreCase) ? "domain"
            : "container";

        bool? isProtected = null;
        if (includeProtection && OperatingSystem.IsWindows() && Bytes(e, "nTSecurityDescriptor") is { } sd)
            isProtected = OuProtection.IsProtected(sd);

        return new AdContainer(
            e.DistinguishedName,
            Str(e, "name") ?? LdapSyntax.FirstValue(e.DistinguishedName),
            Str(e, "description"),
            kind,
            Math.Max(0, LdapSyntax.Depth(e.DistinguishedName) - baseDepth),
            isProtected);
    }

    private static DirectoryAttribute? Attr(SearchResultEntry e, string name)
    {
        if (e.Attributes.Contains(name)) return e.Attributes[name];
        foreach (string n in e.Attributes.AttributeNames)
        {
            if (string.Equals(n, name, StringComparison.OrdinalIgnoreCase)) return e.Attributes[n];
        }
        return null;
    }

    private static string? Str(SearchResultEntry e, string name)
    {
        var a = Attr(e, name);
        if (a is null || a.Count == 0) return null;
        return a.GetValues(typeof(string)).FirstOrDefault() as string;
    }

    private static List<string> Strs(SearchResultEntry e, string name)
    {
        var a = Attr(e, name);
        return a is null ? [] : a.GetValues(typeof(string)).OfType<string>().ToList();
    }

    private static byte[]? Bytes(SearchResultEntry e, string name)
    {
        var a = Attr(e, name);
        if (a is null || a.Count == 0) return null;
        return a.GetValues(typeof(byte[])).FirstOrDefault() as byte[];
    }

    private static DirectoryAttributeModification Replace(string name, params string[] values)
    {
        // REPLACE sans valeur = suppression de l'attribut, sans erreur s'il est absent.
        var mod = new DirectoryAttributeModification { Name = name, Operation = DirectoryAttributeOperation.Replace };
        foreach (var v in values) mod.Add(v);
        return mod;
    }

    private static byte[] EncodePassword(string password) => Encoding.Unicode.GetBytes($"\"{password}\"");

    private static int? ParseInt(string? s) => int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;

    private static long? ParseLong(string? s) => long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;

    private static DateTimeOffset? FromFileTime(string? s)
    {
        if (ParseLong(s) is not { } ft || ft <= 0 || ft == long.MaxValue) return null;
        try { return DateTimeOffset.FromFileTime(ft).ToUniversalTime(); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private static DateTimeOffset? FromGeneralizedTime(string? s)
    {
        if (string.IsNullOrEmpty(s)) return null;
        return DateTimeOffset.TryParseExact(s, ["yyyyMMddHHmmss.0Z", "yyyyMMddHHmmss.fZ", "yyyyMMddHHmmssZ"],
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;
    }
}
