using IntranetAD.Pages.Admin.Vpn;
using IntranetAD.Services.Vpn;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages;

/// <summary>
/// « Mon VPN » : l'utilisateur ne voit et ne télécharge QUE les profils actifs rattachés à son compte.
/// Aucune action de gestion côté utilisateur.
/// </summary>
public sealed class VpnModel(VpnService vpn) : AppPageModel
{
    public bool Enabled => vpn.Enabled;
    public string? LoadError { get; private set; }
    public List<VpnPeerView> Active { get; private set; } = [];
    public int DisabledCount { get; private set; }
    public string? QrFor { get; private set; }
    public string? QrDataUri { get; private set; }

    private string Sam => User.Identity?.Name ?? "";

    public async Task OnGetAsync(string? qrConfig, string? qrId, CancellationToken ct)
    {
        if (!Enabled) return;
        try
        {
            var mine = await vpn.GetUserPeersAsync(Sam, ct);
            Active = mine.Where(v => v.Active).OrderBy(v => v.Label).ToList();
            DisabledCount = mine.Count(v => !v.Active);

            if (qrConfig is not null && qrId is not null
                && Active.FirstOrDefault(v => v.Configuration == qrConfig && v.PeerId == qrId) is { } target)
            {
                var file = await vpn.DownloadAsync(target.Configuration, target.PeerId, ct);
                QrFor = target.PeerId;
                QrDataUri = QrCodes.PngDataUri(file.Content);
            }
        }
        catch (WgDashboardException ex)
        {
            LoadError = ex.Message;
        }
    }

    public async Task<IActionResult> OnGetDownloadAsync(string? config, string? id, CancellationToken ct)
    {
        // Contrôle de propriété côté serveur : le rattachement doit appartenir à l'utilisateur connecté.
        var assignment = config is null || id is null ? null : vpn.FindAssignment(config, id);
        if (assignment is null || !string.Equals(assignment.Sam, Sam, StringComparison.OrdinalIgnoreCase))
            return NotFound();

        try
        {
            var file = await vpn.DownloadAsync(assignment.Configuration, assignment.PeerId, ct);
            return PeerModel.ConfFile(file);
        }
        catch (WgDashboardException ex)
        {
            FlashErr(ex.Message);
            return RedirectToPage();
        }
    }
}
