using IntranetAD.Options;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace IntranetAD.Security;

/// <summary>
/// Anti brute-force côté serveur (mémoire du processus).
/// Deux compteurs : (identifiant + IP) et (IP seule, seuil x3) contre le "password spraying".
/// Le verrouillage AD reste la protection de fond.
/// </summary>
public sealed class LoginThrottle(IMemoryCache cache, IOptions<SecurityOptions> options)
{
    private sealed class Counter
    {
        public int Failures;
        public DateTimeOffset WindowStart;
        public DateTimeOffset BlockedUntil;
    }

    private SecurityOptions O => options.Value;

    /// <summary>Durée restante de blocage, ou null si l'essai est autorisé.</summary>
    public TimeSpan? GetRemainingBlock(string scope, string login, string ip)
    {
        var now = DateTimeOffset.UtcNow;
        TimeSpan? longest = null;
        foreach (var key in Keys(scope, login, ip))
        {
            if (!cache.TryGetValue<Counter>(key, out var c) || c is null) continue;
            lock (c)
            {
                if (c.BlockedUntil > now)
                {
                    var remaining = c.BlockedUntil - now;
                    if (longest is null || remaining > longest) longest = remaining;
                }
            }
        }
        return longest;
    }

    public void RegisterFailure(string scope, string login, string ip)
    {
        var keys = Keys(scope, login, ip);
        Bump(keys[0], O.LoginMaxFailures);
        Bump(keys[1], O.LoginMaxFailures * 3);
    }

    public void Reset(string scope, string login, string ip) => cache.Remove(Keys(scope, login, ip)[0]);

    private static string[] Keys(string scope, string login, string ip) =>
    [
        $"rl:{scope}:u:{login.Trim().ToLowerInvariant()}|{ip}",
        $"rl:{scope}:ip:{ip}",
    ];

    private void Bump(string key, int max)
    {
        var now = DateTimeOffset.UtcNow;
        var window = TimeSpan.FromSeconds(O.LoginWindowSeconds);
        var counter = cache.GetOrCreate(key, entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = window + TimeSpan.FromSeconds(O.LoginBlockSeconds);
            return new Counter { WindowStart = now };
        })!;

        lock (counter)
        {
            if (now - counter.WindowStart > window && counter.BlockedUntil <= now)
            {
                counter.Failures = 0;
                counter.WindowStart = now;
            }

            counter.Failures++;
            if (counter.Failures >= max)
            {
                counter.BlockedUntil = now.AddSeconds(O.LoginBlockSeconds);
                counter.Failures = 0;
                counter.WindowStart = now;
            }
        }
    }
}
