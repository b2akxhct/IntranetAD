using System.Security.Claims;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Security;

/// <summary>
/// Garde-fous appliqués côté serveur avant TOUTE modification de l'annuaire :
/// - l'objet doit être dans le périmètre géré (Ldap:ManagedBaseDn) ;
/// - les comptes et groupes protégés par AD (adminCount=1 : Admins du domaine, etc.) sont intouchables ;
/// - seul un administrateur du portail peut toucher un autre administrateur ou un groupe donnant un rôle du portail ;
/// - on ne peut pas se désactiver ou se supprimer soi-même.
/// </summary>
public sealed class AdminGuard(DirectoryService directory, IOptions<LdapOptions> ldap, IOptions<AccessOptions> access)
{
    private LdapOptions L => ldap.Value;

    public AdUser RequireManageableUser(string? sam, ClaimsPrincipal actor)
    {
        var user = directory.FindUserBySam(sam) ?? throw Deny("Utilisateur introuvable.");
        EnsureManageable(user, actor);
        return user;
    }

    public void EnsureManageable(AdUser user, ClaimsPrincipal actor)
    {
        if (!LdapSyntax.IsSameOrUnder(user.Dn, L.ManagedBaseDn))
            throw Deny($"Ce compte est hors du périmètre géré par le portail ({L.ManagedBaseDn}).");

        if (user.IsPrivileged && !L.AllowManagingPrivilegedAccounts)
            throw Deny("Compte protégé par l'AD (adminCount=1, membre d'un groupe à privilèges) : gestion refusée depuis le portail.");

        if (!actor.IsInRole(Roles.Admin) && directory.IsMemberOfAny(user.Dn, access.Value.AdminGroups))
            throw Deny("Seul un administrateur du portail peut gérer le compte d'un autre administrateur.");
    }

    /// <summary>
    /// Gestion VPN d'un compte : le VPN ne modifie pas l'AD, donc un administrateur du portail peut gérer
    /// les accès de tous (y compris les comptes à privilèges). Les autres rôles suivent les règles habituelles.
    /// </summary>
    public void EnsureVpnManageable(AdUser user, ClaimsPrincipal actor)
    {
        if (actor.IsInRole(Roles.Admin)) return;
        EnsureManageable(user, actor);
    }

    public void EnsureNotSelf(AdUser user, ClaimsPrincipal actor, string action)
    {
        if (LdapSyntax.SameDn(user.Dn, actor.FindFirstValue(AppClaims.Dn)))
            throw Deny($"Impossible de {action} votre propre compte.");
    }

    /// <summary>OU ou conteneur existant, dans le périmètre géré (cible de création ou de déplacement).</summary>
    public string RequireManagedContainer(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || !LdapSyntax.IsSameOrUnder(dn, L.ManagedBaseDn))
            throw Deny("Emplacement cible invalide ou hors du périmètre géré.");
        return directory.GetContainerDn(dn) ?? throw Deny("Emplacement cible introuvable.");
    }

    /// <summary>OU existante, strictement sous la base gérée (la base elle-même n'est jamais modifiable).</summary>
    public AdContainer RequireManagedOu(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || !LdapSyntax.IsStrictlyUnder(dn, L.ManagedBaseDn))
            throw Deny("OU invalide ou hors du périmètre géré (la racine gérée n'est pas modifiable).");
        return directory.GetOu(dn) ?? throw Deny("OU introuvable.");
    }

    /// <summary>Groupe dont on peut modifier les membres.</summary>
    public AdGroup RequireGroupForMembership(string? dn, ClaimsPrincipal actor)
    {
        var group = directory.GetGroupByDn(dn) ?? throw Deny("Groupe introuvable.");
        if (!LdapSyntax.IsSameOrUnder(group.Dn, L.EffectiveGroupBase))
            throw Deny("Ce groupe est hors du périmètre autorisé.");
        if (group.IsPrivileged && !L.AllowManagingPrivilegedAccounts)
            throw Deny("Groupe à privilèges (adminCount=1) : adhésion non modifiable depuis le portail.");
        if (IsRoleGroup(group.Dn) && !actor.IsInRole(Roles.Admin))
            throw Deny("Ce groupe donne des droits sur le portail : réservé aux administrateurs du portail.");
        return group;
    }

    /// <summary>Groupe supprimable : dans le périmètre géré, non protégé, et ne donnant aucun rôle du portail.</summary>
    public AdGroup RequireGroupForDeletion(string? dn)
    {
        var group = directory.GetGroupByDn(dn) ?? throw Deny("Groupe introuvable.");
        if (!LdapSyntax.IsSameOrUnder(group.Dn, L.ManagedBaseDn))
            throw Deny("Seuls les groupes du périmètre géré peuvent être supprimés.");
        if (group.IsPrivileged)
            throw Deny("Groupe à privilèges (adminCount=1) : suppression refusée.");
        if (IsRoleGroup(group.Dn))
            throw Deny("Ce groupe est utilisé par la configuration du portail (Access) : suppression refusée.");
        return group;
    }

    // ------------------------------------------------------------------ Ordinateurs

    /// <summary>Pourquoi un ordinateur n'est pas modifiable depuis le portail (null = modifiable).</summary>
    public string? ComputerReadOnlyReason(AdComputer c)
    {
        if (c.IsDomainController) return "Contrôleur de domaine : jamais modifiable depuis le portail.";
        if (c.IsCritical) return "Objet système de l'AD (isCriticalSystemObject) : non modifiable depuis le portail.";
        if (!IsComputerScope(c.Dn))
            return $"Hors du périmètre géré ({L.ManagedBaseDn}{(L.ComputerContainers.Count > 0 ? ", " + string.Join(", ", L.ComputerContainers) : "")}).";
        return null;
    }

    public AdComputer RequireManageableComputer(string? name)
    {
        var c = directory.FindComputer(name) ?? throw Deny("Ordinateur introuvable.");
        if (ComputerReadOnlyReason(c) is { } reason) throw Deny(reason);
        return c;
    }

    /// <summary>Destination d'un ordinateur : l'OU gérée (et ses sous-conteneurs) ou un conteneur d'ordinateurs déclaré.</summary>
    public string RequireComputerDestination(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn) || !IsComputerScope(dn))
            throw Deny("Emplacement cible invalide ou hors du périmètre géré.");
        return directory.GetContainerDn(dn) ?? throw Deny("Emplacement cible introuvable.");
    }

    /// <summary>Compte à qui attribuer un ordinateur : existant et actif.</summary>
    public AdUser RequireComputerOwner(string? sam)
    {
        var u = directory.FindUserBySam(sam?.Trim()) ?? throw Deny("Compte introuvable.");
        if (u.Disabled) throw Deny("Ce compte est désactivé : attribution refusée.");
        return u;
    }

    private bool IsComputerScope(string dn) =>
        LdapSyntax.IsSameOrUnder(dn, L.ManagedBaseDn) || L.ComputerContainers.Any(c => LdapSyntax.IsSameOrUnder(dn, c));

    private bool IsRoleGroup(string dn) => access.Value.AllRoleGroups.Any(g => LdapSyntax.SameDn(g, dn));

    private static DirectoryOperationFailedException Deny(string message) => new(message);
}
