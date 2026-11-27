using IntranetAD.Services.Audit;

namespace IntranetAD.Services;

/// <summary>
/// Journal d'audit : qui a fait quoi, sur quel objet, depuis quelle IP (jamais de mot de passe).
/// Écrit à la fois dans la base (page Administration → Journal) et dans les logs Serilog (lignes « AUDIT »),
/// qui servent de copie de secours : une base indisponible ne bloque jamais l'action de l'utilisateur.
/// </summary>
public sealed class AuditLog(ILogger<AuditLog> log, IHttpContextAccessor http, AuditRepository repository)
{
    public void Success(string action, string target, string? detail = null)
    {
        var (actor, ip) = Context();
        log.LogInformation("AUDIT {Action} OK actor={Actor} ip={Ip} target={Target} {Detail}", action, actor, ip, target, detail ?? "");
        Store(actor, ip, action, target, true, detail);
    }

    public void Failure(string action, string target, string reason)
    {
        var (actor, ip) = Context();
        log.LogWarning("AUDIT {Action} FAIL actor={Actor} ip={Ip} target={Target} reason={Reason}", action, actor, ip, target, reason);
        Store(actor, ip, action, target, false, reason);
    }

    private void Store(string actor, string ip, string action, string target, bool ok, string? detail)
    {
        try
        {
            repository.Insert(DateTimeOffset.UtcNow, actor, ip, action, target, ok, detail ?? "");
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Journal d'audit : écriture en base impossible ({Action}), la ligne AUDIT du log fait foi", action);
        }
    }

    private (string Actor, string Ip) Context()
    {
        var ctx = http.HttpContext;
        if (ctx is null) return ("système", "-"); // tâche de fond (synchronisation VPN, Proxmox...)
        var actor = ctx.User.Identity?.IsAuthenticated == true ? ctx.User.Identity.Name ?? "?" : "anonyme";
        return (actor, ctx.Connection.RemoteIpAddress?.ToString() ?? "?");
    }
}
