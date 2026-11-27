using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Services.Audit;
using IntranetAD.Services.Proxmox;
using IntranetAD.Services.Vpn;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Dashboard;

/// <summary>Section du tableau de bord : données, ou message d'erreur si la source ne répond pas.</summary>
public sealed record Section<T>(T? Data, string? Error) where T : class
{
    public static Section<T> Ok(T data) => new(data, null);
    public static Section<T> Fail(string error) => new(null, error);
}

public sealed record DashboardAccounts(
    int Total,
    int Disabled,
    IReadOnlyList<AccountHealth> Locked,
    IReadOnlyList<AccountHealth> PasswordExpired,
    IReadOnlyList<AccountHealth> PasswordExpiring,
    IReadOnlyList<AccountHealth> MustChange,
    IReadOnlyList<AccountHealth> AccountExpiring,
    IReadOnlyList<AccountHealth> AccountExpired,
    IReadOnlyList<AccountHealth> Inactive,
    bool Truncated,
    DateTimeOffset LoadedAt)
{
    public int Enabled => Total - Disabled;
}

public sealed record DashboardVpn(int Total, int Active, int Connected, int Disabled, int Orphans, int Missing,
    IReadOnlyList<WgConfiguration> Interfaces);

public sealed record DashboardAudit(int Actions24h, int Failures24h, int LoginFailures24h,
    IReadOnlyList<AuditEntry> Recent, IReadOnlyList<AuditEntry> RecentFailures);

/// <summary>Assemble les indicateurs du tableau de bord, avec un cache court (Dashboard:CacheSeconds).</summary>
public sealed class DashboardService(
    DirectoryService directory,
    VpnService vpn,
    ProxmoxService proxmox,
    AuditRepository auditRepository,
    IMemoryCache cache,
    IOptions<DashboardOptions> options,
    ILogger<DashboardService> log)
{
    public DashboardOptions Options => options.Value;
    public bool VpnEnabled => vpn.Enabled;
    public bool ProxmoxEnabled => proxmox.Enabled;

    public Section<DashboardAccounts> Accounts(bool refresh = false)
    {
        try
        {
            if (!refresh && cache.TryGetValue("dash.accounts", out DashboardAccounts? cached) && cached is not null)
                return Section<DashboardAccounts>.Ok(cached);
            var data = BuildAccounts();
            cache.Set("dash.accounts", data, TimeSpan.FromSeconds(options.Value.CacheSeconds));
            return Section<DashboardAccounts>.Ok(data);
        }
        catch (DirectoryOperationFailedException ex)
        {
            return Section<DashboardAccounts>.Fail(ex.Message);
        }
    }

    public async Task<Section<DashboardVpn>> VpnAsync(CancellationToken ct, bool refresh = false)
    {
        if (!vpn.Enabled) return Section<DashboardVpn>.Fail("non configuré");
        try
        {
            if (!refresh && cache.TryGetValue("dash.vpn", out DashboardVpn? cached) && cached is not null)
                return Section<DashboardVpn>.Ok(cached);
            var peers = await vpn.GetAllPeersAsync(ct);
            var interfaces = await vpn.GetConfigurationsAsync(ct);
            var data = new DashboardVpn(
                peers.Count,
                peers.Count(p => p.Active),
                peers.Count(p => p.Peer is { Connected: true }),
                peers.Count(p => p.Peer is { Restricted: true }),
                peers.Count(p => p.Orphan && !p.Missing),
                peers.Count(p => p.Missing),
                interfaces);
            cache.Set("dash.vpn", data, TimeSpan.FromSeconds(Math.Min(options.Value.CacheSeconds, 60)));
            return Section<DashboardVpn>.Ok(data);
        }
        catch (WgDashboardException ex)
        {
            return Section<DashboardVpn>.Fail(ex.Message);
        }
    }

    public async Task<Section<PveOverview>> ProxmoxAsync(CancellationToken ct, bool refresh = false)
    {
        if (!proxmox.Enabled) return Section<PveOverview>.Fail("non configuré");
        try
        {
            return Section<PveOverview>.Ok(await proxmox.GetOverviewAsync(ct, fresh: refresh));
        }
        catch (ProxmoxException ex)
        {
            return Section<PveOverview>.Fail(ex.Message);
        }
    }

    public Section<DashboardAudit> Audit()
    {
        try
        {
            var since = DateTimeOffset.UtcNow.AddHours(-24);
            return Section<DashboardAudit>.Ok(new DashboardAudit(
                auditRepository.Count(new AuditFilter(From: since)),
                auditRepository.Count(new AuditFilter(From: since, Ok: false)),
                auditRepository.Count(new AuditFilter(From: since, Action: "login", Ok: false)),
                auditRepository.Recent(8),
                auditRepository.Recent(5, new AuditFilter(From: DateTimeOffset.UtcNow.AddDays(-7), Ok: false))));
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException)
        {
            log.LogError(ex, "Tableau de bord : lecture du journal d'audit impossible");
            return Section<DashboardAudit>.Fail("Journal d'audit illisible.");
        }
    }

    private DashboardAccounts BuildAccounts()
    {
        var o = options.Value;
        var now = DateTimeOffset.UtcNow;
        var (all, truncated) = directory.GetAccountOverview();
        var enabled = all.Where(a => !a.Disabled).ToList();
        var pwdLimit = now.AddDays(o.PasswordExpiryWarningDays);
        var accLimit = now.AddDays(o.AccountExpiryWarningDays);
        var inactiveLimit = now.AddDays(-o.InactiveDays);

        return new DashboardAccounts(
            all.Count,
            all.Count(a => a.Disabled),
            enabled.Where(a => a.Locked).OrderBy(a => a.Sam, StringComparer.OrdinalIgnoreCase).ToList(),
            enabled.Where(a => !a.MustChangePassword && a.PasswordExpires is { } p && p <= now).OrderBy(a => a.PasswordExpires).ToList(),
            enabled.Where(a => a.PasswordExpires is { } p && p > now && p <= pwdLimit).OrderBy(a => a.PasswordExpires).ToList(),
            enabled.Where(a => a.MustChangePassword).OrderBy(a => a.Sam, StringComparer.OrdinalIgnoreCase).ToList(),
            enabled.Where(a => a.AccountExpires is { } e && e > now && e <= accLimit).OrderBy(a => a.AccountExpires).ToList(),
            enabled.Where(a => a.AccountExpires is { } e && e <= now).OrderBy(a => a.AccountExpires).ToList(),
            enabled.Where(a => (a.LastLogon ?? a.Created ?? now) < inactiveLimit).OrderBy(a => a.LastLogon ?? DateTimeOffset.MinValue).ToList(),
            truncated,
            now);
    }
}
