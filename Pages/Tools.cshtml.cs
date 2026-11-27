using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Monitoring;
using IntranetAD.Services.Pterodactyl;
using IntranetAD.Services.Tools;
using Microsoft.AspNetCore.Mvc;

namespace IntranetAD.Pages;

public sealed class ToolsModel(
    ToolRepository tools,
    PterodactylClient pterodactyl,
    DirectoryService directory,
    LoginThrottle throttle,
    AuditLog audit,
    ServiceStatusStore statuses,
    PortalClock clock,
    ILogger<ToolsModel> log) : AppPageModel
{
    public IReadOnlyList<Tool> Tools { get; private set; } = [];
    public bool PterodactylEnabled => pterodactyl.Enabled;
    public string? PterodactylUrl => pterodactyl.PanelUrl;
    public string? LoginBase { get; private set; }

    public PortalClock Clock => clock;

    public ServiceStatus? Status(Tool t) => t.Monitor ? statuses.Get(ServiceStatusStore.ToolKey(t.Id)) : null;

    public void OnGet()
    {
        LoginBase = User.FindFirst(AppClaims.Upn)?.Value;
        try
        {
            Tools = tools.VisibleFor(ActorGroupCns);
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException)
        {
            log.LogError(ex, "Lecture du catalogue d'outils impossible");
            FlashErr("Catalogue d'outils indisponible.");
        }
    }

    public async Task<IActionResult> OnPostPteroSyncAsync(string? pteroPassword, CancellationToken ct)
    {
        var sam = User.Identity?.Name ?? "";
        if (throttle.GetRemainingBlock("ptero", sam, ClientIp) is not null)
        {
            FlashErr("Trop de tentatives. Réessayez plus tard.");
            return RedirectToPage();
        }

        try
        {
            var me = directory.GetUserByDn(ActorDn) ?? throw new DirectoryOperationFailedException("Compte introuvable.");
            var result = await pterodactyl.SyncAsync(me, pteroPassword ?? "", ct);
            if (result.Ok)
            {
                audit.Success("pterodactyl.sync", me.Sam);
                FlashOk(result.Message);
            }
            else
            {
                throttle.RegisterFailure("ptero", sam, ClientIp);
                audit.Failure("pterodactyl.sync", me.Sam, result.Message);
                FlashErr(result.Message);
            }
        }
        catch (DirectoryOperationFailedException ex)
        {
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }
}
