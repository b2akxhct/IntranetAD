using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services.Vpn;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Vpn;

public sealed class IndexModel(VpnService vpn, VpnAccess access) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string? Config { get; set; }
    [BindProperty(SupportsGet = true)] public string? State { get; set; }
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }

    public bool Enabled => vpn.Enabled;
    public string? LoadError { get; private set; }
    public IReadOnlyList<WgConfiguration> Configurations { get; private set; } = [];
    public List<VpnPeerView> Peers { get; private set; } = [];
    public int TotalCount { get; private set; }
    public int OrphanCount { get; private set; }
    public int MissingCount { get; private set; }
    public string? DefaultConfiguration => vpn.Options.DefaultConfiguration;
    public int MaxPeersPerUser => vpn.Options.MaxPeersPerUser;

    public async Task OnGetAsync(CancellationToken ct)
    {
        if (!Enabled) return;
        try
        {
            Configurations = await vpn.GetConfigurationsAsync(ct);
            var all = await vpn.GetAllPeersAsync(ct);
            TotalCount = all.Count;
            OrphanCount = all.Count(v => v.Orphan);
            MissingCount = all.Count(v => v.Missing);

            IEnumerable<VpnPeerView> q = all;
            if (!string.IsNullOrWhiteSpace(Config)) q = q.Where(v => string.Equals(v.Configuration, Config, StringComparison.OrdinalIgnoreCase));
            q = State switch
            {
                "connected" => q.Where(v => v.Peer is { Connected: true }),
                "active" => q.Where(v => v.Active),
                "disabled" => q.Where(v => v.Peer is { Restricted: true }),
                "orphan" => q.Where(v => v.Orphan),
                "missing" => q.Where(v => v.Missing),
                _ => q,
            };
            if (!string.IsNullOrWhiteSpace(Q))
            {
                var s = Q.Trim();
                q = q.Where(v =>
                    (v.Assignment?.Sam.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false)
                    || v.Label.Contains(s, StringComparison.OrdinalIgnoreCase)
                    || (v.Peer?.Name.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (v.Peer?.AllowedIp.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false));
            }
            Peers = q.OrderBy(v => v.Assignment?.Sam ?? "￿", StringComparer.OrdinalIgnoreCase).ThenBy(v => v.Label).ToList();
        }
        catch (WgDashboardException ex)
        {
            LoadError = ex.Message;
        }
    }

    public async Task<IActionResult> OnPostCreateAsync(string? sam, string? configuration, string? device, bool psk, CancellationToken ct)
    {
        try
        {
            var user = access.RequireUser(sam, User);
            var peer = await vpn.CreateForUserAsync(user.Sam, configuration ?? "", new VpnPeerRequest(device ?? "", null, null, null, null, null, psk),
                User.Identity?.Name ?? "?", ct);
            FlashOk($"Accès VPN créé pour {user.Sam} ({peer.AllowedIp}).");
            return RedirectToPage("Peer", new { config = configuration, id = peer.Id });
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
            return Back();
        }
    }

    public Task<IActionResult> OnPostSetEnabledAsync(string pc, string pid, bool enabled, CancellationToken ct) =>
        Run(pc, pid, () => vpn.SetEnabledAsync(pc, pid, enabled, ct), enabled ? "Peer réactivé." : "Peer désactivé.");

    public Task<IActionResult> OnPostDeleteAsync(string pc, string pid, CancellationToken ct) =>
        Run(pc, pid, () => vpn.DeleteAsync(pc, pid, ct), "Peer supprimé.");

    public async Task<IActionResult> OnPostAssignAsync(string pc, string pid, string? sam, CancellationToken ct)
    {
        try
        {
            var user = access.RequireUser(sam, User);
            await vpn.AssignAsync(pc, pid, user.Sam, null, User.Identity?.Name ?? "?", ct);
            FlashOk($"Peer rattaché à {user.Sam}.");
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
        }
        return Back();
    }

    public async Task<IActionResult> OnPostToggleAsync(string iface, CancellationToken ct)
    {
        try
        {
            var running = await vpn.ToggleConfigurationAsync(iface, ct);
            FlashOk(running ? $"Interface {iface} allumée." : $"Interface {iface} éteinte.");
        }
        catch (WgDashboardException ex)
        {
            FlashErr(ex.Message);
        }
        return Back();
    }

    public async Task<IActionResult> OnPostBulkAsync(List<string>? items, string? bulkAction, CancellationToken ct)
    {
        var refs = (items ?? [])
            .Select(i => i.Split('|', 2))
            .Where(p => p.Length == 2)
            .Take(500)
            .ToList();
        if (refs.Count == 0) { FlashErr("Aucun peer sélectionné."); return Back(); }
        if (bulkAction is not ("enable" or "disable" or "delete")) { FlashErr("Action inconnue."); return Back(); }

        int ok = 0, ko = 0;
        string? firstError = null;
        foreach (var r in refs)
        {
            try
            {
                access.EnsureCanManagePeer(r[0], r[1], User);
                if (bulkAction == "delete") await vpn.DeleteAsync(r[0], r[1], ct);
                else await vpn.SetEnabledAsync(r[0], r[1], bulkAction == "enable", ct);
                ok++;
            }
            catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
            {
                firstError ??= ex.Message;
                ko++;
            }
        }
        var msg = $"{ok} peer(s) traité(s), {ko} échec(s).";
        if (ko > 0) FlashErr($"{msg} {firstError}"); else FlashOk(msg);
        return Back();
    }

    private async Task<IActionResult> Run(string config, string id, Func<Task> action, string success)
    {
        try
        {
            access.EnsureCanManagePeer(config, id, User);
            await action();
            FlashOk(success);
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
        }
        return Back();
    }

    private IActionResult Back() => RedirectToPage(new { config = Config, state = State, q = Q });
}
