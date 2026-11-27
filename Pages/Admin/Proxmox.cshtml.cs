using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Services;
using IntranetAD.Services.Proxmox;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Memory;

namespace IntranetAD.Pages.Admin;

/// <summary>Proxmox VE : état du cluster, comptes du royaume AD, synchronisation (administrateurs du portail).</summary>
public sealed class ProxmoxModel(ProxmoxService proxmox, AuditLog audit, PortalClock clock, IMemoryCache cache) : AppPageModel
{
    public bool Enabled => proxmox.Enabled;
    public IntranetAD.Options.ProxmoxOptions Options => proxmox.Options;
    public PortalClock Clock => clock;

    public PveOverview? Overview { get; private set; }
    public List<PveUserView> Users { get; private set; } = [];
    public string? OverviewError { get; private set; }
    public string? UsersError { get; private set; }
    public PveTaskResult? LastTask { get; private set; }
    public bool LastTaskDryRun { get; private set; }

    private string TaskKey => "pve.task:" + (User.Identity?.Name ?? "?");

    public async Task OnGetAsync(bool refresh, CancellationToken ct)
    {
        if (!Enabled) return;
        try { Overview = await proxmox.GetOverviewAsync(ct, fresh: refresh); }
        catch (ProxmoxException ex) { OverviewError = ex.Message; }

        try { Users = await proxmox.GetRealmUsersAsync(ct); }
        catch (Exception ex) when (ex is ProxmoxException or DirectoryOperationFailedException) { UsersError = ex.Message; }

        if (cache.TryGetValue(TaskKey, out (PveTaskResult Task, bool DryRun) last))
        {
            LastTask = last.Task;
            LastTaskDryRun = last.DryRun;
        }
    }

    public async Task<IActionResult> OnPostSyncAsync(bool dryRun, CancellationToken ct)
    {
        if (!Enabled) return RedirectToPage();
        try
        {
            var result = await proxmox.SyncRealmAsync(dryRun, ct);
            // Le journal de la tâche est trop long pour un cookie : conservé 10 minutes en mémoire, pour cet utilisateur.
            cache.Set(TaskKey, (result, dryRun), TimeSpan.FromMinutes(10));
            if (result.Ok) FlashOk(dryRun ? "Simulation terminée : rien n'a été modifié. Voir le détail ci-dessous." : $"Royaume « {Options.Realm} » synchronisé.");
            else FlashErr(result.Finished ? $"La synchronisation a échoué : {result.ExitStatus}" : "La synchronisation est toujours en cours : actualisez dans un instant.");
        }
        catch (ProxmoxException ex)
        {
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostReconcileAsync(CancellationToken ct)
    {
        if (!Enabled) return RedirectToPage();
        try
        {
            var r = await proxmox.ReconcileAsync(ct);
            if (r.Aborted is not null)
            {
                audit.Failure("proxmox.reconcile", Options.Realm, r.Aborted);
                FlashErr($"Alignement annulé : {r.Aborted}.");
            }
            else
            {
                audit.Success("proxmox.reconcile", Options.Realm, $"{r.Disabled} désactivé(s), {r.Enabled} réactivé(s)");
                FlashOk($"{r.Checked} compte(s) vérifié(s) : {r.Disabled} désactivé(s), {r.Enabled} réactivé(s).");
            }
        }
        catch (ProxmoxException ex)
        {
            FlashErr(ex.Message);
        }
        return RedirectToPage();
    }
}
