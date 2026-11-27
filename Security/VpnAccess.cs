using System.Security.Claims;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Services.Vpn;

namespace IntranetAD.Security;

/// <summary>Contrôles d'accès des actions VPN d'administration (en plus de la policy VpnAdmin).</summary>
public sealed class VpnAccess(VpnService vpn, DirectoryService directory, AdminGuard guard)
{
    /// <summary>Compte AD auquel on veut donner un accès VPN.</summary>
    public AdUser RequireUser(string? sam, ClaimsPrincipal actor)
    {
        var user = directory.FindUserBySam(sam?.Trim())
                   ?? throw new DirectoryOperationFailedException("Compte AD introuvable.");
        guard.EnsureVpnManageable(user, actor);
        return user;
    }

    /// <summary>
    /// Un peer rattaché à un compte se gère avec les mêmes droits que ce compte.
    /// Orphelins et peers de comptes supprimés : gérables par tout administrateur VPN.
    /// </summary>
    public void EnsureCanManagePeer(string configuration, string peerId, ClaimsPrincipal actor)
    {
        var a = vpn.FindAssignment(configuration, peerId);
        if (a is null) return;
        var owner = directory.FindUserBySam(a.Sam);
        if (owner is null) return;
        guard.EnsureVpnManageable(owner, actor);
    }
}
