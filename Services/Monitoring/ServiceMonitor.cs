using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Security;
using IntranetAD.Infrastructure;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Services.Proxmox;
using IntranetAD.Services.Tools;
using IntranetAD.Services.Vpn;
using Microsoft.Extensions.Options;

namespace IntranetAD.Services.Monitoring;

public enum ServiceState { Unknown, Up, Degraded, Down }

public sealed record ServiceStatus(
    string Key,
    string Name,
    string Kind,          // "tool" ou "integration"
    string? Url,
    ServiceState State,
    string Detail,
    DateTimeOffset CheckedAt,
    DateTimeOffset Since,
    int? LatencyMs,
    bool CertificateProblem)
{
    public string Label => State switch
    {
        ServiceState.Up => "En ligne",
        ServiceState.Degraded => "Erreur",
        ServiceState.Down => "Hors ligne",
        _ => "Inconnu",
    };

    public string PillClass => State switch
    {
        ServiceState.Up => CertificateProblem ? "warn" : "ok",
        ServiceState.Degraded => "warn",
        ServiceState.Down => "err",
        _ => "",
    };
}

/// <summary>Derniers états connus, en mémoire (recalculés au démarrage).</summary>
public sealed class ServiceStatusStore
{
    private readonly ConcurrentDictionary<string, ServiceStatus> _items = new(StringComparer.Ordinal);

    public ServiceStatus? Get(string key) => _items.TryGetValue(key, out var s) ? s : null;

    public IReadOnlyList<ServiceStatus> All() =>
        _items.Values.OrderBy(s => s.Kind == "integration" ? 0 : 1).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();

    public static string ToolKey(long id) => $"tool:{id}";

    /// <summary>Enregistre un résultat ; retourne l'état précédent (null au premier test).</summary>
    public ServiceState? Set(string key, string name, string kind, string? url, ServiceState state, string detail, int? latency, bool certProblem)
    {
        var now = DateTimeOffset.UtcNow;
        ServiceState? previous = null;
        _items.AddOrUpdate(key,
            _ => new ServiceStatus(key, name, kind, url, state, detail, now, now, latency, certProblem),
            (_, old) =>
            {
                previous = old.State;
                return new ServiceStatus(key, name, kind, url, state, detail, now, old.State == state ? old.Since : now, latency, certProblem);
            });
        return previous;
    }

    public void RemoveExcept(IReadOnlySet<string> keep)
    {
        foreach (var k in _items.Keys)
        {
            if (!keep.Contains(k)) _items.TryRemove(k, out _);
        }
    }
}

/// <summary>
/// Teste régulièrement, depuis le serveur, les outils du catalogue (option « Surveiller ») et les
/// intégrations (AD, WGDashboard, Proxmox). Un outil est « en ligne » s'il répond, quel que soit le code
/// HTTP (une page de connexion 401/302 compte) ; « erreur » sur un code 5xx ; « hors ligne » sans réponse.
/// Aucun identifiant n'est envoyé : le certificat TLS est contrôlé mais un certificat invalide n'empêche pas le test.
/// </summary>
public sealed class ServiceMonitorService(
    IServiceScopeFactory scopes,
    IHttpClientFactory httpFactory,
    ServiceStatusStore store,
    IOptions<MonitoringOptions> options,
    ILogger<ServiceMonitorService> log) : BackgroundService
{
    public const string HttpClientName = "monitor";
    public static readonly HttpRequestOptionsKey<string> CertErrorKey = new("intranetad.cert-errors");

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken); }
        catch (OperationCanceledException) { return; }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(options.Value.IntervalSeconds));
        do
        {
            try
            {
                await CheckAllAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                log.LogError(ex, "Surveillance des services interrompue");
            }
        }
        while (await Next(timer, stoppingToken));
    }

    private async Task CheckAllAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var sp = scope.ServiceProvider;
        var keep = new HashSet<string>(StringComparer.Ordinal);
        var checks = new List<Task>();

        // --- Intégrations ---
        keep.Add("int:ad");
        checks.Add(Integration("int:ad", "Active Directory (LDAPS)", ct, async () =>
        {
            var directory = sp.GetRequiredService<DirectoryService>();
            await Task.Run(directory.TestServiceBind, ct);
            return $"{directory.Options.Server}:{directory.Options.Port}";
        }));

        var wg = sp.GetRequiredService<WgDashboardClient>();
        if (wg.Enabled)
        {
            keep.Add("int:wg");
            checks.Add(Integration("int:wg", "WGDashboard (VPN)", ct, async () =>
            {
                var configs = await wg.GetConfigurationsAsync(ct);
                return $"{configs.Count(c => c.Running)}/{configs.Count} interface(s) en service";
            }));
        }

        var pve = sp.GetRequiredService<ProxmoxClient>();
        if (pve.Enabled)
        {
            keep.Add("int:pve");
            checks.Add(Integration("int:pve", "Proxmox VE", ct, async () => "version " + await pve.GetVersionAsync(ct)));
        }

        // --- Outils du catalogue ---
        List<Tool> tools;
        try { tools = sp.GetRequiredService<ToolRepository>().All(); }
        catch (Exception ex) { log.LogWarning(ex, "Surveillance : catalogue d'outils illisible"); tools = []; }

        foreach (var t in tools.Where(t => t.Enabled && t.Monitor && InputRules.IsHttpUrl(t.EffectiveCheckUrl)))
        {
            var key = ServiceStatusStore.ToolKey(t.Id);
            keep.Add(key);
            checks.Add(ProbeAsync(key, t.Title, t.EffectiveCheckUrl, ct));
        }

        await Task.WhenAll(checks);
        store.RemoveExcept(keep);
    }

    private async Task Integration(string key, string name, CancellationToken ct, Func<Task<string>> check)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(Math.Max(10, options.Value.TimeoutSeconds * 3)));
            var detail = await check().WaitAsync(timeout.Token);
            Record(key, name, "integration", null, ServiceState.Up, detail, (int)sw.ElapsedMilliseconds, false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            Record(key, name, "integration", null, ServiceState.Down, "pas de réponse dans le délai", null, false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Record(key, name, "integration", null, ServiceState.Down, ex.Message, null, false);
        }
    }

    private async Task ProbeAsync(string key, string name, string url, CancellationToken ct)
    {
        var http = httpFactory.CreateClient(HttpClientName);
        var sw = Stopwatch.StartNew();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(options.Value.TimeoutSeconds));
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            // Nouvelle connexion à chaque test : le certificat est revérifié à chaque fois.
            req.Headers.ConnectionClose = true;
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            var ms = (int)sw.ElapsedMilliseconds;
            req.Options.TryGetValue(CertErrorKey, out var certErrors);
            var certProblem = !string.IsNullOrEmpty(certErrors);
            var code = (int)resp.StatusCode;

            if (code >= 500)
                Record(key, name, "tool", url, ServiceState.Degraded, $"HTTP {code}", ms, certProblem);
            else
                Record(key, name, "tool", url, ServiceState.Up,
                    certProblem ? $"HTTP {code}, certificat non valide ({certErrors})" : $"HTTP {code}", ms, certProblem);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            Record(key, name, "tool", url, ServiceState.Down, $"pas de réponse en {options.Value.TimeoutSeconds} s", null, false);
        }
        catch (HttpRequestException ex)
        {
            Record(key, name, "tool", url, ServiceState.Down, Describe(ex), null, false);
        }
    }

    private void Record(string key, string name, string kind, string? url, ServiceState state, string detail, int? ms, bool cert)
    {
        var previous = store.Set(key, name, kind, url, state, detail, ms, cert);
        if (previous is { } p && p != state)
        {
            if (state == ServiceState.Up) log.LogInformation("Service « {Name} » de nouveau en ligne.", name);
            else log.LogWarning("Service « {Name} » : {State} ({Detail}).", name, state == ServiceState.Down ? "hors ligne" : "en erreur", detail);
        }
        else if (previous is null && state != ServiceState.Up)
        {
            log.LogWarning("Service « {Name} » : {State} ({Detail}).", name, state == ServiceState.Down ? "hors ligne" : "en erreur", detail);
        }
    }

    private static string Describe(HttpRequestException ex) => ex.HttpRequestError switch
    {
        HttpRequestError.NameResolutionError => "nom introuvable (DNS)",
        HttpRequestError.ConnectionError => "connexion refusée ou impossible",
        HttpRequestError.SecureConnectionError => "échec de la connexion TLS",
        _ => ex.Message,
    };

    private static async Task<bool> Next(PeriodicTimer timer, CancellationToken ct)
    {
        try { return await timer.WaitForNextTickAsync(ct); }
        catch (OperationCanceledException) { return false; }
    }

    /// <summary>Validation TLS des tests : accepte tout, mais note les erreurs pour les signaler.</summary>
    public static bool RecordCertificate(HttpRequestMessage req, SslPolicyErrors errors)
    {
        if (errors != SslPolicyErrors.None) req.Options.Set(CertErrorKey, errors.ToString());
        return true;
    }
}
