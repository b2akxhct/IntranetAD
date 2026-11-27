using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Proxmox;

/// <summary>
/// Tâche de fond Proxmox : synchronisation planifiée du royaume (Proxmox:RealmSyncHours) puis alignement
/// des comptes Proxmox sur l'état de leur compte AD (Proxmox:DisableWithAd), toutes les Proxmox:SyncMinutes.
/// Si Proxmox ou l'annuaire ne répond pas, le passage est abandonné et repris au suivant.
/// </summary>
public sealed class ProxmoxSyncService(
    IServiceScopeFactory scopes,
    IOptions<ProxmoxOptions> options,
    ILogger<ProxmoxSyncService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = options.Value;
        if (!o.Enabled)
        {
            log.LogInformation("Proxmox : intégration désactivée (Proxmox:BaseUrl / TokenId / TokenSecret vides).");
            return;
        }

        try { await Task.Delay(TimeSpan.FromSeconds(45), stoppingToken); }
        catch (OperationCanceledException) { return; }

        using (var scope = scopes.CreateScope())
        {
            var client = scope.ServiceProvider.GetRequiredService<ProxmoxClient>();
            try
            {
                var version = await client.GetVersionAsync(stoppingToken);
                var users = await client.GetUsersAsync(o.Realm, stoppingToken);
                log.LogInformation("Proxmox joignable (version {Version}), {Count} compte(s) dans le royaume « {Realm} ».",
                    version, users.Count, o.Realm);
            }
            catch (ProxmoxException ex)
            {
                log.LogError("Proxmox : {Message}", ex.Message);
            }
        }

        var lastRealmSync = DateTimeOffset.UtcNow;
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(o.SyncMinutes));
        do
        {
            try
            {
                using var scope = scopes.CreateScope();
                var pve = scope.ServiceProvider.GetRequiredService<ProxmoxService>();

                if (o.RealmSyncHours > 0 && DateTimeOffset.UtcNow - lastRealmSync >= TimeSpan.FromHours(o.RealmSyncHours))
                {
                    lastRealmSync = DateTimeOffset.UtcNow;
                    var r = await pve.SyncRealmAsync(dryRun: false, stoppingToken);
                    if (r.Ok) log.LogInformation("Proxmox : royaume « {Realm} » synchronisé.", o.Realm);
                    else log.LogWarning("Proxmox : synchronisation du royaume « {Realm} » : {Status}", o.Realm, r.Finished ? r.ExitStatus : "toujours en cours");
                }

                if (o.DisableWithAd)
                {
                    var result = await pve.ReconcileAsync(stoppingToken);
                    if (result.Aborted is not null)
                        log.LogWarning("Proxmox : alignement sur l'AD reporté : {Reason}", result.Aborted);
                    else if (result.Disabled + result.Enabled > 0)
                        log.LogInformation("Proxmox : {Disabled} compte(s) désactivé(s), {Enabled} réactivé(s) d'après l'AD.", result.Disabled, result.Enabled);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (ProxmoxException ex)
            {
                log.LogWarning("Proxmox : passage reporté : {Message}", ex.Message);
            }
            catch (Exception ex)
            {
                log.LogError(ex, "Proxmox : synchronisation interrompue");
            }
        }
        while (await Next(timer, stoppingToken));
    }

    private static async Task<bool> Next(PeriodicTimer timer, CancellationToken ct)
    {
        try { return await timer.WaitForNextTickAsync(ct); }
        catch (OperationCanceledException) { return false; }
    }
}
