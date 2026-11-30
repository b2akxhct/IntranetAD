namespace IntranetAD.Security;

public static class Roles
{
    /// <summary>Administrateur du portail : tout, y compris le catalogue d'outils.</summary>
    public const string Admin = "portal-admin";
    public const string UserAdmin = "user-admin";
    public const string DomainAdmin = "domain-admin";
    public const string VpnAdmin = "vpn-admin";
}

public static class Policies
{
    public const string PortalAdmin = "PortalAdmin";
    public const string UserAdmin = "UserAdmin";
    public const string DomainAdmin = "DomainAdmin";
    public const string VpnAdmin = "VpnAdmin";
    /// <summary>N'importe quel rôle d'administration (tableau de bord).</summary>
    public const string AnyAdmin = "AnyAdmin";
    /// <summary>Ordinateurs : admins du portail, des comptes et du domaine.</summary>
    public const string MachineAdmin = "MachineAdmin";
}

public static class AppClaims
{
    public const string Dn = "ad:dn";
    public const string Upn = "ad:upn";
    public const string Group = "ad:group";          // CN des groupes directs (catalogue d'outils)
    public const string ValidatedAt = "ad:validated"; // horodatage unix de la dernière vérification AD
}
