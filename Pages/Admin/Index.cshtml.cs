using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Dashboard;
using IntranetAD.Services.Monitoring;
using IntranetAD.Services.Proxmox;

namespace IntranetAD.Pages.Admin;

/// <summary>Tableau de bord d'administration : chaque section n'est chargée que pour les rôles concernés.</summary>
public sealed class IndexModel(DashboardService dashboard, ServiceStatusStore statuses, PortalClock clock) : AppPageModel
{
    public bool CanUsers { get; private set; }
    public bool CanVpn { get; private set; }
    public bool IsAdmin { get; private set; }

    public Section<DashboardAccounts>? Accounts { get; private set; }
    public Section<DashboardVpn>? Vpn { get; private set; }
    public Section<PveOverview>? Proxmox { get; private set; }
    public Section<DashboardAudit>? Audit { get; private set; }
    public IReadOnlyList<ServiceStatus> Services { get; private set; } = [];

    public PortalClock Clock => clock;
    public DashboardService Dashboard => dashboard;

    public async Task OnGetAsync(bool refresh, CancellationToken ct)
    {
        IsAdmin = User.IsInRole(Roles.Admin);
        CanUsers = IsAdmin || User.IsInRole(Roles.UserAdmin);
        CanVpn = IsAdmin || User.IsInRole(Roles.UserAdmin) || User.IsInRole(Roles.VpnAdmin);

        if (CanUsers) Accounts = dashboard.Accounts(refresh);
        if (CanVpn && dashboard.VpnEnabled) Vpn = await dashboard.VpnAsync(ct, refresh);
        if (IsAdmin && dashboard.ProxmoxEnabled) Proxmox = await dashboard.ProxmoxAsync(ct, refresh);
        if (IsAdmin) Audit = dashboard.Audit();
        Services = statuses.All();
    }
}

/// <summary>Liste de comptes « à traiter » du tableau de bord.</summary>
/// <param name="Kind">Date affichée : pwd (expiration du mot de passe), account (expiration du compte), logon (dernière connexion), none.</param>
public sealed record AccountListModel(string Title, IReadOnlyList<Infrastructure.Ldap.AccountHealth> Items, string Kind, bool Unlock = false, int Max = 8);
