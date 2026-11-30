using System.ComponentModel.DataAnnotations;

namespace IntranetAD.Options;

/// <summary>Connexion à l'Active Directory (toujours en LDAPS).</summary>
public sealed class LdapOptions
{
    public const string Section = "Ldap";

    [Required] public string Server { get; set; } = "";
    [Range(1, 65535)] public int Port { get; set; } = 636;

    /// <summary>Empreinte SHA-256 (hex) du certificat LDAPS attendu. Recommandé quand Server est une IP.</summary>
    public string? CertificateThumbprint { get; set; }

    /// <summary>Accepter n'importe quel certificat. À éviter : préférer CertificateThumbprint.</summary>
    public bool AllowInvalidCertificate { get; set; }

    [Required] public string BindDn { get; set; } = "";
    [Required] public string BindPassword { get; set; } = "";

    /// <summary>Racine du domaine, ex. DC=exemple,DC=local.</summary>
    [Required] public string RootDn { get; set; } = "";

    /// <summary>Où chercher les comptes qui se connectent (défaut : RootDn).</summary>
    public string? UserSearchBaseDn { get; set; }

    /// <summary>Périmètre d'administration : aucun objet hors de cette base ne peut être modifié.</summary>
    [Required] public string ManagedBaseDn { get; set; } = "";

    /// <summary>Où chercher les groupes pour les adhésions (défaut : RootDn).</summary>
    public string? GroupBaseDn { get; set; }

    /// <summary>Où chercher les ordinateurs affichés dans le portail (défaut : RootDn).</summary>
    public string? ComputerSearchBaseDn { get; set; }

    /// <summary>
    /// Conteneurs, en plus de ManagedBaseDn, dont les ordinateurs sont gérables (attribution, déplacement vers
    /// l'OU gérée). Typiquement le conteneur par défaut des ordinateurs : CN=Computers,DC=exemple,DC=local.
    /// </summary>
    public List<string> ComputerContainers { get; set; } = new();

    /// <summary>Suffixe UPN proposé à la création (ex. exemple.local).</summary>
    public string? DefaultUpnSuffix { get; set; }

    [Range(1, 120)] public int TimeoutSeconds { get; set; } = 15;
    [Range(10, 20000)] public int MaxResults { get; set; } = 2000;

    /// <summary>Autoriser la gestion des comptes adminCount=1 (Admins du domaine, etc.). Défaut : non.</summary>
    public bool AllowManagingPrivilegedAccounts { get; set; }

    /// <summary>Arrêter l'application si le compte de service ne peut pas se connecter au démarrage.</summary>
    public bool FailFastOnStartup { get; set; }

    public string EffectiveUserSearchBase => string.IsNullOrWhiteSpace(UserSearchBaseDn) ? RootDn : UserSearchBaseDn!;
    public string EffectiveGroupBase => string.IsNullOrWhiteSpace(GroupBaseDn) ? RootDn : GroupBaseDn!;
    public string EffectiveComputerBase => string.IsNullOrWhiteSpace(ComputerSearchBaseDn) ? RootDn : ComputerSearchBaseDn!;
}

/// <summary>Rôles du portail, déterminés par appartenance (récursive) à des groupes AD.</summary>
public sealed class AccessOptions
{
    public const string Section = "Access";

    /// <summary>Administrateurs du portail : tous les droits, y compris la gestion des outils.</summary>
    public List<string> AdminGroups { get; set; } = new();

    /// <summary>Gestion des comptes utilisateurs (en plus des AdminGroups).</summary>
    public List<string> UserAdminGroups { get; set; } = new();

    /// <summary>Gestion des OU et des groupes (en plus des AdminGroups).</summary>
    public List<string> DomainAdminGroups { get; set; } = new();

    /// <summary>Gestion du VPN WireGuard (en plus des AdminGroups et UserAdminGroups).</summary>
    public List<string> VpnAdminGroups { get; set; } = new();

    public IEnumerable<string> AllRoleGroups =>
        AdminGroups.Concat(UserAdminGroups).Concat(DomainAdminGroups).Concat(VpnAdminGroups);
}

/// <summary>Intégration WGDashboard (VPN WireGuard).</summary>
public sealed class WireGuardOptions
{
    public const string Section = "WireGuard";

    /// <summary>URL de WGDashboard, ex. http://wg.exemple.local:10086 (vide = fonction VPN désactivée).</summary>
    public string? BaseUrl { get; set; }

    /// <summary>Clé API WGDashboard (Settings → API Keys). Secret : appsettings.Local.json.</summary>
    public string? ApiKey { get; set; }

    public bool AllowInvalidCertificate { get; set; }

    /// <summary>Interfaces gérables par le portail (vide = toutes).</summary>
    public List<string> AllowedConfigurations { get; set; } = new();

    /// <summary>Interface proposée par défaut à la création.</summary>
    public string? DefaultConfiguration { get; set; }

    /// <summary>Fréquence de synchronisation avec l'AD (comptes désactivés, supprimés...).</summary>
    [Range(1, 1440)] public int SyncMinutes { get; set; } = 10;

    /// <summary>
    /// Délai avant suppression des peers d'un compte disparu de l'AD (ils sont désactivés immédiatement).
    /// Protège contre une suppression par erreur (compte déplacé hors du domaine, panne...).
    /// </summary>
    [Range(0, 720)] public int DeletionGraceHours { get; set; } = 24;

    /// <summary>Supprimer (true) ou seulement désactiver (false) les peers d'un compte supprimé.</summary>
    public bool DeletePeersOfDeletedAccounts { get; set; } = true;

    /// <summary>Nombre maximal d'appareils par utilisateur (0 = illimité).</summary>
    [Range(0, 100)] public int MaxPeersPerUser { get; set; } = 5;

    public bool Enabled => !string.IsNullOrWhiteSpace(BaseUrl) && !string.IsNullOrWhiteSpace(ApiKey);
}

public sealed class SecurityOptions
{
    public const string Section = "Security";

    /// <summary>Cookies marqués Secure + HSTS. À laisser à true derrière le reverse proxy HTTPS.</summary>
    public bool RequireHttps { get; set; } = true;

    /// <summary>IP des reverse proxies dont on accepte X-Forwarded-For / X-Forwarded-Proto.</summary>
    public List<string> KnownProxies { get; set; } = new();

    [Range(5, 720)] public int SessionMinutes { get; set; } = 30;

    /// <summary>Fréquence de revérification du compte dans l'AD (désactivé, verrouillé, groupes...).</summary>
    [Range(1, 60)] public int RevalidateMinutes { get; set; } = 5;

    [Range(3, 100)] public int LoginMaxFailures { get; set; } = 10;
    [Range(60, 86400)] public int LoginWindowSeconds { get; set; } = 1200;
    [Range(60, 86400)] public int LoginBlockSeconds { get; set; } = 1200;

    /// <summary>Dossier des clés Data Protection (défaut : App_Data/keys).</summary>
    public string? DataProtectionKeysPath { get; set; }
}

public sealed class HCaptchaOptions
{
    public const string Section = "HCaptcha";

    public string? SiteKey { get; set; }
    public string? Secret { get; set; }

    public bool Enabled => !string.IsNullOrWhiteSpace(SiteKey) && !string.IsNullOrWhiteSpace(Secret);
}

public sealed class PterodactylOptions
{
    public const string Section = "Pterodactyl";

    public string? BaseUrl { get; set; }
    public string? ApplicationApiKey { get; set; }
    public string DefaultLanguage { get; set; } = "fr";
    public bool AllowInvalidCertificate { get; set; }

    public bool Enabled => !string.IsNullOrWhiteSpace(BaseUrl) && !string.IsNullOrWhiteSpace(ApplicationApiKey);
}

public sealed class PortalOptions
{
    public const string Section = "Portal";

    [Required, StringLength(60)] public string Title { get; set; } = "Intranet";
    [Required] public string DatabasePath { get; set; } = "App_Data/intranet.sqlite";
    [Range(10, 500)] public int AdminPageSize { get; set; } = 50;
    [Required] public string TimeZone { get; set; } = "Europe/Paris";

    /// <summary>Durée de conservation du journal d'audit en base (purge chaque nuit).</summary>
    [Range(7, 3650)] public int AuditRetentionDays { get; set; } = 365;
}

/// <summary>Seuils du tableau de bord d'administration.</summary>
public sealed class DashboardOptions
{
    public const string Section = "Dashboard";

    /// <summary>Mots de passe signalés quand ils expirent dans moins de N jours.</summary>
    [Range(1, 90)] public int PasswordExpiryWarningDays { get; set; } = 14;

    /// <summary>Comptes signalés quand ils expirent dans moins de N jours.</summary>
    [Range(1, 365)] public int AccountExpiryWarningDays { get; set; } = 30;

    /// <summary>Compte « inactif » : aucune connexion depuis N jours (lastLogonTimestamp, précis à ~14 jours).</summary>
    [Range(15, 3650)] public int InactiveDays { get; set; } = 90;

    /// <summary>Durée du cache des indicateurs (évite de solliciter l'AD à chaque affichage).</summary>
    [Range(10, 3600)] public int CacheSeconds { get; set; } = 120;
}

/// <summary>Surveillance de la disponibilité des services (outils du catalogue et intégrations).</summary>
public sealed class MonitoringOptions
{
    public const string Section = "Monitoring";

    [Range(15, 3600)] public int IntervalSeconds { get; set; } = 60;
    [Range(1, 60)] public int TimeoutSeconds { get; set; } = 5;
}

/// <summary>Intégration Proxmox VE (API REST, jeton d'API).</summary>
public sealed class ProxmoxOptions
{
    public const string Section = "Proxmox";

    /// <summary>URL de l'API, ex. https://pve.exemple.local:8006 (vide = intégration désactivée).</summary>
    public string? BaseUrl { get; set; }

    /// <summary>Identifiant du jeton : utilisateur@realm!nom (ex. intranet@pve!portail).</summary>
    public string? TokenId { get; set; }

    /// <summary>Secret du jeton (UUID affiché une seule fois à sa création). Secret : appsettings.Local.json.</summary>
    public string? TokenSecret { get; set; }

    /// <summary>Royaume Proxmox relié à l'AD (type « ad » ou « ldap »), ex. ad.</summary>
    public string Realm { get; set; } = "ad";

    /// <summary>Empreinte SHA-256 (hex) du certificat attendu. Proxmox utilise par défaut un certificat auto-signé.</summary>
    public string? CertificateThumbprint { get; set; }

    /// <summary>Accepter n'importe quel certificat. À éviter : préférer CertificateThumbprint.</summary>
    public bool AllowInvalidCertificate { get; set; }

    /// <summary>Désactiver dans Proxmox les comptes désactivés, expirés ou supprimés dans l'AD (et les réactiver ensuite).</summary>
    public bool DisableWithAd { get; set; } = true;

    /// <summary>Fréquence du contrôle AD → Proxmox.</summary>
    [Range(1, 1440)] public int SyncMinutes { get; set; } = 10;

    /// <summary>Synchronisation automatique du royaume toutes les N heures (0 = seulement à la demande).</summary>
    [Range(0, 168)] public int RealmSyncHours { get; set; } = 0;

    /// <summary>Portée de la synchronisation du royaume : users, groups ou both.</summary>
    public string RealmSyncScope { get; set; } = "both";

    /// <summary>
    /// remove-vanished de Proxmox : vide = réglage du royaume (sync-defaults-options), sinon
    /// « none » ou une liste parmi acl;properties;entry (entry supprime les comptes disparus de l'AD).
    /// </summary>
    public string? RealmSyncRemoveVanished { get; set; }

    public bool Enabled =>
        !string.IsNullOrWhiteSpace(BaseUrl) && !string.IsNullOrWhiteSpace(TokenId) && !string.IsNullOrWhiteSpace(TokenSecret);
}
