using IntranetAD.Infrastructure.Ldap;
using Microsoft.Extensions.Caching.Memory;

namespace IntranetAD.Services;

/// <summary>
/// Ordinateurs attribués à un compte (« Géré par »), avec un cache court : la barre latérale l'interroge
/// à chaque page pour afficher ou non « Mes machines ».
/// </summary>
public sealed class MyMachines(DirectoryService directory, IMemoryCache cache, ILogger<MyMachines> log)
{
    private static readonly TimeSpan Ttl = TimeSpan.FromMinutes(5);

    public IReadOnlyList<AdComputer> For(string? userDn, bool fresh = false)
    {
        if (string.IsNullOrWhiteSpace(userDn)) return [];
        var key = "machines:" + userDn.ToLowerInvariant();
        if (!fresh && cache.TryGetValue(key, out IReadOnlyList<AdComputer>? cached) && cached is not null) return cached;
        try
        {
            var list = directory.GetComputersManagedBy(userDn);
            cache.Set(key, list, Ttl);
            return list;
        }
        catch (DirectoryOperationFailedException ex)
        {
            log.LogWarning("Ordinateurs de {Dn} illisibles : {Message}", userDn, ex.Message);
            // AD indisponible : on ne réessaie pas à chaque page pendant une minute.
            IReadOnlyList<AdComputer> none = [];
            cache.Set(key, none, TimeSpan.FromMinutes(1));
            return none;
        }
    }

    /// <summary>À appeler après une attribution ou un retrait, pour l'ancien et le nouveau compte.</summary>
    public void Forget(params string?[] userDns)
    {
        foreach (var dn in userDns.Where(d => !string.IsNullOrWhiteSpace(d)))
            cache.Remove("machines:" + dn!.ToLowerInvariant());
    }
}
