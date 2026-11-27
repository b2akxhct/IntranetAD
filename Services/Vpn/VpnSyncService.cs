using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Vpn;

/// <summary>
/// Synchronisation périodique AD → VPN, pour les changements faits hors du portail :
/// - compte désactivé ou expiré : ses peers sont désactivés (puis réactivés quand le compte revient) ;
/// - compte introuvable : peers désactivés tout de suite, supprimés après Wireguard:DeletionGraceHours.
/// Si l'annuaire ou WGDashboard ne répond pas, le passage est abandonné : rien n'est supprimé « à l'aveugle ».
/// </summary>
public sealed class VpnSyncService(
    IServiceScopeFactory scopes,
    DirectoryService directory,
    IOptions<WireGuardOptions> options,
    ILogger<VpnSyncService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled)
        {
            log.LogInformation("VPN : intégration WGDashboard désactivée (WireGuard:BaseUrl / ApiKey vides).");
            return;
        }

        try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken); }
        catch (OperationCanceledException) { return; }

        await CheckConnectionAsync(stoppingToken);

        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(options.Value.SyncMinutes));
        do
        {
            try
            {
                await SyncOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                log.LogError(ex, "VPN : synchronisation AD → WGDashboard interrompue");
            }
        }
        while (await WaitNext(timer, stoppingToken));
    }

    private static async Task<bool> WaitNext(PeriodicTimer timer, CancellationToken ct)
    {
        try { return await timer.WaitForNextTickAsync(ct); }
        catch (OperationCanceledException) { return false; }
    }

    private async Task CheckConnectionAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var vpn = scope.ServiceProvider.GetRequiredService<VpnService>();
        try
        {
            var configs = await vpn.GetConfigurationsAsync(ct);
            log.LogInformation("VPN : WGDashboard joignable, {Count} interface(s) gérée(s) : {Names}",
                configs.Count, string.Join(", ", configs.Select(c => c.Name)));
        }
        catch (WgDashboardException ex)
        {
            log.LogError("VPN : {Message}", ex.Message);
        }
    }

    private async Task SyncOnceAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var vpn = scope.ServiceProvider.GetRequiredService<VpnService>();
        var now = DateTimeOffset.UtcNow;
        var grace = TimeSpan.FromHours(options.Value.DeletionGraceHours);

        foreach (var group in vpn.AssignmentsByUser().ToList())
        {
            ct.ThrowIfCancellationRequested();
            var sam = group.Key;

            AdUser? user;
            try
            {
                user = directory.FindUserBySam(sam);
            }
            catch (DirectoryOperationFailedException ex)
            {
                log.LogWarning("VPN : annuaire indisponible, synchronisation reportée ({Message})", ex.Message);
                return;
            }

            try
            {
                if (user is null)
                {
                    var since = group.Select(a => a.OwnerMissingSince).Where(d => d is not null).Min();
                    if (since is null)
                    {
                        vpn.MarkOwnerMissing(sam, now);
                        await vpn.SuspendUserAsync(sam, "compte introuvable dans l'AD", ct);
                    }
                    else if (now - since.Value >= grace)
                    {
                        await vpn.RemoveUserAsync(sam, ct);
                    }
                    continue;
                }

                if (group.Any(a => a.OwnerMissingSince is not null)) vpn.MarkOwnerMissing(sam, null);

                if (user.Disabled || user.IsExpired(now))
                    await vpn.SuspendUserAsync(sam, user.Disabled ? "compte désactivé" : "compte expiré", ct);
                else
                    await vpn.ResumeUserAsync(sam, ct);
            }
            catch (WgDashboardException ex)
            {
                log.LogWarning("VPN : synchronisation de {Sam} impossible : {Message}", sam, ex.Message);
                return; // WGDashboard indisponible : on réessaiera au prochain passage
            }
        }
    }
}
