using System.Globalization;
using System.Security.Claims;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;

namespace IntranetAD.Security;

/// <summary>Construit l'identité de session à partir du compte AD (rôles = groupes, récursivement).</summary>
public sealed class UserPrincipalFactory(DirectoryService directory, IOptions<AccessOptions> access)
{
    public ClaimsPrincipal Create(AdUser user)
    {
        var a = access.Value;
        var isAdmin = directory.IsMemberOfAny(user.Dn, a.AdminGroups);
        var isUserAdmin = isAdmin || directory.IsMemberOfAny(user.Dn, a.UserAdminGroups);
        var isDomainAdmin = isAdmin || directory.IsMemberOfAny(user.Dn, a.DomainAdminGroups);
        var isVpnAdmin = isAdmin || isUserAdmin || directory.IsMemberOfAny(user.Dn, a.VpnAdminGroups);

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, user.Sam),
            new(ClaimTypes.GivenName, user.GivenName ?? ""),
            new(AppClaims.Dn, user.Dn),
            new(AppClaims.Upn, user.Upn ?? ""),
            new(AppClaims.ValidatedAt, DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)),
        };
        claims.AddRange(user.GroupNames.Distinct(StringComparer.OrdinalIgnoreCase).Select(g => new Claim(AppClaims.Group, g)));
        if (isAdmin) claims.Add(new Claim(ClaimTypes.Role, Roles.Admin));
        if (isUserAdmin) claims.Add(new Claim(ClaimTypes.Role, Roles.UserAdmin));
        if (isDomainAdmin) claims.Add(new Claim(ClaimTypes.Role, Roles.DomainAdmin));
        if (isVpnAdmin) claims.Add(new Claim(ClaimTypes.Role, Roles.VpnAdmin));

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme, ClaimTypes.Name, ClaimTypes.Role);
        return new ClaimsPrincipal(identity);
    }
}
