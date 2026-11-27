using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Audit;

/// <summary>Purge du journal d'audit : au démarrage puis toutes les 24 h, au-delà de Portal:AuditRetentionDays.</summary>
public sealed class AuditPurgeService(AuditRepository repository, IOptions<PortalOptions> options, ILogger<AuditPurgeService> log)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromMinutes(2), stoppingToken); }
        catch (OperationCanceledException) { return; }

        using var timer = new PeriodicTimer(TimeSpan.FromHours(24));
        do
        {
            try
            {
                var days = options.Value.AuditRetentionDays;
                var removed = repository.PurgeBefore(DateTimeOffset.UtcNow.AddDays(-days));
                if (removed > 0) log.LogInformation("Journal d'audit : {Count} ligne(s) de plus de {Days} jours supprimée(s).", removed, days);
            }
            catch (Exception ex)
            {
                log.LogError(ex, "Journal d'audit : purge impossible");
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
