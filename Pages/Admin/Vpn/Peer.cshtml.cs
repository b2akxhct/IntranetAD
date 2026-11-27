using System.Text;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services.Vpn;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages.Admin.Vpn;

public sealed class PeerModel(VpnService vpn, VpnAccess access) : AppPageModel
{
    [BindProperty(SupportsGet = true)] public string Config { get; set; } = "";
    [BindProperty(SupportsGet = true)] public string Id { get; set; } = "";

    public VpnPeerView? View { get; private set; }
    public string? QrDataUri { get; private set; }
    public string? AccessError { get; private set; }

    public async Task<IActionResult> OnGetAsync(bool qr, CancellationToken ct)
    {
        try
        {
            View = await vpn.GetPeerAsync(Config, Id, ct);
            try { access.EnsureCanManagePeer(Config, Id, User); }
            catch (DirectoryOperationFailedException ex) { AccessError = ex.Message; }

            if (qr && AccessError is null && View.Active)
            {
                var file = await vpn.DownloadAsync(Config, Id, ct);
                QrDataUri = QrCodes.PngDataUri(file.Content);
            }
        }
        catch (WgDashboardException ex)
        {
            FlashErr(ex.Message);
            return RedirectToPage("Index");
        }
        return Page();
    }

    public async Task<IActionResult> OnGetDownloadAsync(CancellationToken ct)
    {
        try
        {
            access.EnsureCanManagePeer(Config, Id, User);
            var file = await vpn.DownloadAsync(Config, Id, ct);
            return ConfFile(file);
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
            return Back();
        }
    }

    public Task<IActionResult> OnPostUpdateAsync(string? name, string? device, string? allowedIp, string? dns,
        string? endpointAllowedIp, int mtu, int keepalive, string? notes, CancellationToken ct) =>
        Run(() => vpn.UpdateAsync(Config, Id,
            new WgPeerSettings((name ?? "").Trim(), (allowedIp ?? "").Trim(), (dns ?? "").Trim(),
                (endpointAllowedIp ?? "").Trim(), mtu, keepalive, (notes ?? "").Trim()),
            device, ct), "Réglages enregistrés.");

    public Task<IActionResult> OnPostSetEnabledAsync(bool enabled, CancellationToken ct) =>
        Run(() => vpn.SetEnabledAsync(Config, Id, enabled, ct), enabled ? "Peer réactivé." : "Peer désactivé.");

    public Task<IActionResult> OnPostResetAsync(CancellationToken ct) =>
        Run(() => vpn.ResetDataAsync(Config, Id, ct), "Compteur de trafic remis à zéro.");

    public Task<IActionResult> OnPostAddScheduleAsync(string? kind, string? date, string? gb, string? action, CancellationToken ct) =>
        Run(() => vpn.AddScheduleAsync(Config, Id, kind ?? "", (kind == "date" ? date : gb) ?? "", action ?? "", ct), "Règle planifiée ajoutée.");

    public Task<IActionResult> OnPostDeleteScheduleAsync(string? jobId, CancellationToken ct) =>
        Run(() => vpn.DeleteScheduleAsync(Config, Id, jobId ?? "", ct), "Règle supprimée.");

    public async Task<IActionResult> OnPostAssignAsync(string? sam, string? device, CancellationToken ct)
    {
        try
        {
            access.EnsureCanManagePeer(Config, Id, User);
            var user = access.RequireUser(sam, User);
            await vpn.AssignAsync(Config, Id, user.Sam, device, User.Identity?.Name ?? "?", ct);
            FlashOk($"Peer rattaché à {user.Sam}.");
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
        }
        return Back();
    }

    public IActionResult OnPostUnassign()
    {
        try
        {
            access.EnsureCanManagePeer(Config, Id, User);
            vpn.Unassign(Config, Id);
            FlashOk("Rattachement retiré : le peer est maintenant orphelin.");
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
        }
        return Back();
    }

    public async Task<IActionResult> OnPostDeleteAsync(CancellationToken ct)
    {
        try
        {
            access.EnsureCanManagePeer(Config, Id, User);
            await vpn.DeleteAsync(Config, Id, ct);
            FlashOk("Peer supprimé.");
            return RedirectToPage("Index");
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
            return Back();
        }
    }

    private async Task<IActionResult> Run(Func<Task> action, string success)
    {
        try
        {
            access.EnsureCanManagePeer(Config, Id, User);
            await action();
            FlashOk(success);
        }
        catch (Exception ex) when (ex is WgDashboardException or DirectoryOperationFailedException)
        {
            FlashErr(ex.Message);
        }
        return Back();
    }

    private IActionResult Back() => RedirectToPage(new { config = Config, id = Id });

    internal static FileContentResult ConfFile(WgConfigFile file)
    {
        var name = new string(file.FileName.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.').ToArray());
        if (name.Length == 0) name = "wireguard";
        return new FileContentResult(Encoding.UTF8.GetBytes(file.Content), "application/octet-stream")
        {
            FileDownloadName = name + ".conf",
        };
    }
}
