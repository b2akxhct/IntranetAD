using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Text.RegularExpressions;
using IntranetAD.Infrastructure;
using IntranetAD.Infrastructure.Ldap;
using IntranetAD.Options;
using IntranetAD.Security;
using IntranetAD.Services;
using IntranetAD.Services.Audit;
using IntranetAD.Services.Dashboard;
using IntranetAD.Services.Data;
using IntranetAD.Services.Monitoring;
using IntranetAD.Services.Proxmox;
using IntranetAD.Services.Pterodactyl;
using IntranetAD.Services.Tools;
using IntranetAD.Services.Vpn;
using IntranetAD.Services.Wapt;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

// ---------------------------------------------------------------------------
// Configuration : appsettings.json (sans secret) + appsettings.Local.json (secrets, ACL restreinte)
// + variables d'environnement INTRANETAD_Section__Cle (ex. INTRANETAD_Ldap__BindPassword).
// ---------------------------------------------------------------------------
builder.Configuration
    .AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false)
    .AddEnvironmentVariables(prefix: "INTRANETAD_");

builder.Host.UseSerilog((ctx, services, cfg) => cfg
    .ReadFrom.Configuration(ctx.Configuration)
    .ReadFrom.Services(services)
    .Enrich.FromLogContext());

// ---------------------------------------------------------------------------
// Options validées au démarrage : une config incomplète empêche l'application de démarrer.
// ---------------------------------------------------------------------------
builder.Services.AddOptions<LdapOptions>()
    .Bind(builder.Configuration.GetSection(LdapOptions.Section))
    .ValidateDataAnnotations()
    .Validate(o => LdapSyntax.IsSameOrUnder(o.ManagedBaseDn, o.RootDn), "Ldap:ManagedBaseDn doit être sous Ldap:RootDn.")
    .Validate(o => LdapSyntax.IsSameOrUnder(o.EffectiveUserSearchBase, o.RootDn), "Ldap:UserSearchBaseDn doit être sous Ldap:RootDn.")
    .Validate(o => LdapSyntax.IsSameOrUnder(o.EffectiveGroupBase, o.RootDn), "Ldap:GroupBaseDn doit être sous Ldap:RootDn.")
    .Validate(o => LdapSyntax.IsSameOrUnder(o.EffectiveComputerBase, o.RootDn), "Ldap:ComputerSearchBaseDn doit être sous Ldap:RootDn.")
    .Validate(o => o.ComputerContainers.All(c => LdapSyntax.LooksLikeDn(c) && LdapSyntax.IsSameOrUnder(c, o.RootDn)),
        "Ldap:ComputerContainers : DN complets, sous Ldap:RootDn (ex. CN=Computers,DC=exemple,DC=local).")
    .ValidateOnStart();

builder.Services.AddOptions<AccessOptions>()
    .Bind(builder.Configuration.GetSection(AccessOptions.Section))
    .Validate(o => o.AdminGroups.Count > 0, "Access:AdminGroups doit contenir au moins un DN de groupe.")
    .Validate(o => o.AllRoleGroups.All(LdapSyntax.LooksLikeDn), "Access : chaque groupe doit être un DN complet (CN=...,DC=...).")
    .ValidateOnStart();

builder.Services.AddOptions<SecurityOptions>()
    .Bind(builder.Configuration.GetSection(SecurityOptions.Section))
    .ValidateDataAnnotations()
    .Validate(o => o.KnownProxies.All(p => IPAddress.TryParse(p, out _)), "Security:KnownProxies : adresses IP invalides.")
    .ValidateOnStart();

builder.Services.AddOptions<HCaptchaOptions>()
    .Bind(builder.Configuration.GetSection(HCaptchaOptions.Section));

builder.Services.AddOptions<PterodactylOptions>()
    .Bind(builder.Configuration.GetSection(PterodactylOptions.Section))
    .Validate(o => !o.Enabled || (Uri.TryCreate(o.BaseUrl, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps),
        "Pterodactyl:BaseUrl doit être une URL https.")
    .ValidateOnStart();

builder.Services.AddOptions<WireGuardOptions>()
    .Bind(builder.Configuration.GetSection(WireGuardOptions.Section))
    .ValidateDataAnnotations()
    .Validate(o => !o.Enabled || (Uri.TryCreate(o.BaseUrl, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps)),
        "WireGuard:BaseUrl doit être une URL http(s) complète.")
    .ValidateOnStart();

builder.Services.AddOptions<ProxmoxOptions>()
    .Bind(builder.Configuration.GetSection(ProxmoxOptions.Section))
    .ValidateDataAnnotations()
    .Validate(o => !o.Enabled || (Uri.TryCreate(o.BaseUrl, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps),
        "Proxmox:BaseUrl doit être une URL https complète (ex. https://pve.exemple.local:8006).")
    .Validate(o => !o.Enabled || Regex.IsMatch(o.TokenId!, @"^[^\s@!]+@[A-Za-z][A-Za-z0-9.\-_]*![A-Za-z][A-Za-z0-9.\-_]*$"),
        "Proxmox:TokenId attendu sous la forme utilisateur@realm!jeton (ex. intranet@pve!portail).")
    .Validate(o => Regex.IsMatch(o.Realm, @"^[A-Za-z][A-Za-z0-9.\-_]{1,31}$"), "Proxmox:Realm invalide.")
    .Validate(o => o.RealmSyncScope is "users" or "groups" or "both", "Proxmox:RealmSyncScope : users, groups ou both.")
    .Validate(o => string.IsNullOrWhiteSpace(o.RealmSyncRemoveVanished)
        || Regex.IsMatch(o.RealmSyncRemoveVanished, @"^(none|(acl|properties|entry)(;(acl|properties|entry))*)$"),
        "Proxmox:RealmSyncRemoveVanished : vide, none, ou une liste parmi acl;properties;entry.")
    .ValidateOnStart();

builder.Services.AddOptions<DashboardOptions>()
    .Bind(builder.Configuration.GetSection(DashboardOptions.Section))
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddOptions<MonitoringOptions>()
    .Bind(builder.Configuration.GetSection(MonitoringOptions.Section))
    .ValidateDataAnnotations()
    .ValidateOnStart();

builder.Services.AddOptions<PortalOptions>()
    .Bind(builder.Configuration.GetSection(PortalOptions.Section))
    .ValidateDataAnnotations()
    .ValidateOnStart();

var security = builder.Configuration.GetSection(SecurityOptions.Section).Get<SecurityOptions>() ?? new SecurityOptions();
// Cookies « Secure » dès que la connexion d'origine est en HTTPS (proxy : X-Forwarded-Proto).
// SameAsRequest et non Always : l'accès HTTP de test se pilote à chaud depuis la page Paramètres
// (HttpAccessPolicy + HttpAccessMiddleware), sans redémarrage ; en production via le proxy, rien ne change.
var cookieSecure = CookieSecurePolicy.SameAsRequest;

// ---------------------------------------------------------------------------
// Reverse proxy : X-Forwarded-* accepté uniquement depuis les proxies déclarés.
// ---------------------------------------------------------------------------
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.ForwardLimit = 1;
    foreach (var proxy in security.KnownProxies)
    {
        if (IPAddress.TryParse(proxy, out var ip)) o.KnownProxies.Add(ip);
    }
});

// ---------------------------------------------------------------------------
// Data Protection : clés persistées (sessions valides après redémarrage) et chiffrées par DPAPI sous Windows.
// ---------------------------------------------------------------------------
var keysPath = string.IsNullOrWhiteSpace(security.DataProtectionKeysPath)
    ? Path.Combine(builder.Environment.ContentRootPath, "App_Data", "keys")
    : security.DataProtectionKeysPath;
var dataProtection = builder.Services.AddDataProtection()
    .SetApplicationName("IntranetAD")
    .PersistKeysToFileSystem(new DirectoryInfo(keysPath));
if (OperatingSystem.IsWindows())
    dataProtection.ProtectKeysWithDpapi(protectToLocalMachine: true);

// ---------------------------------------------------------------------------
// Authentification par cookie + autorisation par rôles (groupes AD).
// ---------------------------------------------------------------------------
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "IntranetAD.Auth";
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.Cookie.SecurePolicy = cookieSecure;
        o.ExpireTimeSpan = TimeSpan.FromMinutes(security.SessionMinutes);
        o.SlidingExpiration = true;
        o.LoginPath = "/Account/Login";
        o.LogoutPath = "/Account/Logout";
        o.AccessDeniedPath = "/Account/AccessDenied";
        o.EventsType = typeof(CookieRevalidator);
    });

builder.Services.AddAuthorization(o =>
{
    // Tout est privé par défaut ; seules les pages explicitement anonymes sont publiques.
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
    o.AddPolicy(Policies.PortalAdmin, p => p.RequireRole(Roles.Admin));
    o.AddPolicy(Policies.UserAdmin, p => p.RequireRole(Roles.Admin, Roles.UserAdmin));
    o.AddPolicy(Policies.DomainAdmin, p => p.RequireRole(Roles.Admin, Roles.DomainAdmin));
    o.AddPolicy(Policies.VpnAdmin, p => p.RequireRole(Roles.Admin, Roles.UserAdmin, Roles.VpnAdmin));
    o.AddPolicy(Policies.MachineAdmin, p => p.RequireRole(Roles.Admin, Roles.UserAdmin, Roles.DomainAdmin));
    o.AddPolicy(Policies.AnyAdmin, p => p.RequireRole(Roles.Admin, Roles.UserAdmin, Roles.DomainAdmin, Roles.VpnAdmin));
});

builder.Services.AddAntiforgery(o =>
{
    o.Cookie.Name = "IntranetAD.Csrf";
    o.Cookie.SameSite = SameSiteMode.Strict;
    // SameAsRequest et non Always : avec Always, l'anti-CSRF LÈVE UNE EXCEPTION (erreur 500 sur tous les
    // formulaires) dès qu'une requête arrive en HTTP — test en http://localhost, ou proxy qui n'envoie pas
    // X-Forwarded-Proto. Ce cookie n'est pas un secret de session : le cookie d'authentification reste Always.
    o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
});

builder.Services.Configure<CookieTempDataProviderOptions>(o =>
{
    o.Cookie.Name = "IntranetAD.Flash";
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.Cookie.SecurePolicy = cookieSecure;
    o.Cookie.IsEssential = true;
});

builder.Services.AddRazorPages(o =>
{
    o.Conventions.AuthorizeFolder("/Admin/Users", Policies.UserAdmin);
    o.Conventions.AuthorizeFolder("/Admin/Domain", Policies.DomainAdmin);
    o.Conventions.AuthorizePage("/Admin/Tools", Policies.PortalAdmin);
    o.Conventions.AuthorizePage("/Admin/Settings", Policies.PortalAdmin);
    o.Conventions.AuthorizeFolder("/Admin/Vpn", Policies.VpnAdmin);
    o.Conventions.AuthorizePage("/Admin/Index", Policies.AnyAdmin);
    o.Conventions.AuthorizeFolder("/Admin/Machines", Policies.MachineAdmin);
    o.Conventions.AuthorizeFolder("/Admin/Wapt", Policies.PortalAdmin);
    o.Conventions.AuthorizePage("/Admin/Audit", Policies.PortalAdmin);
    o.Conventions.AuthorizePage("/Admin/Proxmox", Policies.PortalAdmin);
    o.Conventions.AllowAnonymousToFolder("/Account");
    o.Conventions.AllowAnonymousToPage("/Error");
});

builder.Services.AddMemoryCache();
builder.Services.AddHttpContextAccessor();

// ---------------------------------------------------------------------------
// Services applicatifs
// ---------------------------------------------------------------------------
builder.Services.AddSingleton<LdapConnectionFactory>();
builder.Services.AddSingleton<DirectoryService>();
builder.Services.AddSingleton<UserPrincipalFactory>();
builder.Services.AddSingleton<LoginThrottle>();
builder.Services.AddSingleton<PasswordChangeTicket>();
builder.Services.AddSingleton<AuditRepository>();
builder.Services.AddSingleton<AuditLog>();
builder.Services.AddHostedService<AuditPurgeService>();
builder.Services.AddSingleton<PortalClock>();
builder.Services.AddSingleton<AppDatabase>();
builder.Services.AddSingleton<HttpAccessPolicy>();
builder.Services.AddSingleton<ToolRepository>();
builder.Services.AddSingleton<VpnAssignmentRepository>();
builder.Services.AddTransient<VpnService>();
builder.Services.AddHostedService<VpnSyncService>();
builder.Services.AddSingleton<ProxmoxStateRepository>();
builder.Services.AddTransient<ProxmoxService>();
builder.Services.AddHostedService<ProxmoxSyncService>();
builder.Services.AddSingleton<ServiceStatusStore>();
builder.Services.AddHostedService<ServiceMonitorService>();
builder.Services.AddScoped<DashboardService>();
builder.Services.AddSingleton<MyMachines>();
builder.Services.AddSingleton<WaptSettings>();
builder.Services.AddSingleton<WaptSessionStore>();
builder.Services.AddTransient<WaptClient>();
builder.Services.AddScoped<AdminGuard>();
builder.Services.AddScoped<VpnAccess>();
builder.Services.AddScoped<CookieRevalidator>();

builder.Services.AddHttpClient<HCaptchaVerifier>(c => c.Timeout = TimeSpan.FromSeconds(10));

builder.Services.AddHttpClient<PterodactylClient>((sp, c) =>
    {
        var o = sp.GetRequiredService<IOptions<PterodactylOptions>>().Value;
        if (o.Enabled)
        {
            c.BaseAddress = new Uri(o.BaseUrl!.TrimEnd('/') + "/api/application/");
            c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", o.ApplicationApiKey);
        }
        c.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        c.Timeout = TimeSpan.FromSeconds(20);
    })
    .ConfigurePrimaryHttpMessageHandler(sp =>
    {
        var o = sp.GetRequiredService<IOptions<PterodactylOptions>>().Value;
        var handler = new HttpClientHandler();
        if (o.AllowInvalidCertificate)
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        return handler;
    });

builder.Services.AddHttpClient<WgDashboardClient>((sp, c) =>
    {
        var o = sp.GetRequiredService<IOptions<WireGuardOptions>>().Value;
        if (o.Enabled)
        {
            c.BaseAddress = new Uri(o.BaseUrl!.TrimEnd('/') + "/");
            c.DefaultRequestHeaders.Add(WgDashboardClient.ApiKeyHeader, o.ApiKey);
        }
        c.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        c.Timeout = TimeSpan.FromSeconds(20);
    })
    .ConfigurePrimaryHttpMessageHandler(sp =>
    {
        var o = sp.GetRequiredService<IOptions<WireGuardOptions>>().Value;
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        if (o.AllowInvalidCertificate)
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        return handler;
    });

builder.Services.AddHttpClient<ProxmoxClient>((sp, c) =>
    {
        var o = sp.GetRequiredService<IOptions<ProxmoxOptions>>().Value;
        if (o.Enabled)
        {
            c.BaseAddress = new Uri(o.BaseUrl!.TrimEnd('/') + "/api2/json/");
            // Format propre à Proxmox (PVEAPIToken=…=…) : ajouté sans validation du schéma.
            c.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", ProxmoxClient.AuthorizationValue(o));
        }
        c.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        c.Timeout = TimeSpan.FromSeconds(30);
    })
    .ConfigurePrimaryHttpMessageHandler(sp =>
    {
        var o = sp.GetRequiredService<IOptions<ProxmoxOptions>>().Value;
        return new HttpClientHandler
        {
            AllowAutoRedirect = false,
            // Proxmox utilise par défaut un certificat auto-signé : épinglage par empreinte SHA-256 recommandé.
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                errors == SslPolicyErrors.None
                || (cert is not null && !string.IsNullOrWhiteSpace(o.CertificateThumbprint) && CertificatePin.Matches(cert, o.CertificateThumbprint))
                || (string.IsNullOrWhiteSpace(o.CertificateThumbprint) && o.AllowInvalidCertificate),
        };
    });

// Tests de disponibilité : pas de cookie, pas de redirection suivie, certificat noté mais non bloquant.
builder.Services.AddHttpClient(ServiceMonitorService.HttpClientName, c =>
    {
        c.DefaultRequestHeaders.UserAgent.ParseAdd("IntranetAD-Monitor/1.0");
        c.Timeout = TimeSpan.FromSeconds(60);
    })
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        ServerCertificateCustomValidationCallback = (req, _, _, errors) => ServiceMonitorService.RecordCertificate(req, errors),
    });

// ---------------------------------------------------------------------------
var app = builder.Build();

app.Services.GetRequiredService<ToolRepository>().EnsureSchema();
app.Services.GetRequiredService<VpnAssignmentRepository>().EnsureSchema();
app.Services.GetRequiredService<AuditRepository>().EnsureSchema();
app.Services.GetRequiredService<ProxmoxStateRepository>().EnsureSchema();
app.Services.GetRequiredService<HttpAccessPolicy>().Load();
StartupChecks.Run(app);

app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    if (security.RequireHttps) app.UseHsts();
}

// 400 (anti-CSRF), 403, 404... : page lisible au lieu d'une page blanche.
app.UseStatusCodePagesWithReExecute("/Error", "?code={0}");
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseStaticFiles();
app.UseSerilogRequestLogging(); // méthode, chemin, statut, durée — jamais le corps des requêtes

app.UseRouting();
app.UseAuthentication();
app.UseMiddleware<HttpAccessMiddleware>(); // accès HTTP non autorisé : déconnexion / refus des envois
app.UseAuthorization();

// Les pages dynamiques ne doivent jamais être mises en cache (données personnelles).
app.Use(async (ctx, next) =>
{
    // Même valeur que celle imposée par l'anti-CSRF (évite un avertissement à chaque page).
    ctx.Response.Headers.CacheControl = "no-cache, no-store";
    ctx.Response.Headers.Pragma = "no-cache";
    await next();
});

app.MapRazorPages();
app.MapGet("/health", () => Results.Text("ok")).AllowAnonymous();

app.Run();

/// <summary>Vérifications et avertissements au démarrage.</summary>
internal static class StartupChecks
{
    public static void Run(WebApplication app)
    {
        var log = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Startup");
        var ldap = app.Services.GetRequiredService<IOptions<LdapOptions>>().Value;
        var hcaptcha = app.Services.GetRequiredService<IOptions<HCaptchaOptions>>().Value;
        var ptero = app.Services.GetRequiredService<IOptions<PterodactylOptions>>().Value;
        var sec = app.Services.GetRequiredService<IOptions<SecurityOptions>>().Value;

        if (ldap.AllowInvalidCertificate && string.IsNullOrWhiteSpace(ldap.CertificateThumbprint))
            log.LogWarning("LDAPS : le certificat du serveur N'EST PAS vérifié (Ldap:AllowInvalidCertificate). Renseignez plutôt Ldap:CertificateThumbprint.");
        if (!hcaptcha.Enabled)
            log.LogWarning("hCaptcha désactivé (HCaptcha:SiteKey / Secret vides) : seule la limitation de tentatives protège la connexion.");
        if (ptero.Enabled && ptero.AllowInvalidCertificate)
            log.LogWarning("Pterodactyl : certificat TLS non vérifié (Pterodactyl:AllowInvalidCertificate).");
        if (ldap.AllowManagingPrivilegedAccounts)
            log.LogWarning("Ldap:AllowManagingPrivilegedAccounts=true : les comptes à privilèges sont gérables depuis le portail.");
        var wg = app.Services.GetRequiredService<IOptions<WireGuardOptions>>().Value;
        if (wg.Enabled && wg.BaseUrl!.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            log.LogWarning("VPN : WGDashboard est joint en HTTP : la clé API et les fichiers .conf circulent en clair sur le réseau local. Limitez l'accès au port de WGDashboard au seul serveur IntranetAD.");
        if (wg.Enabled && wg.AllowInvalidCertificate)
            log.LogWarning("VPN : certificat TLS de WGDashboard non vérifié (WireGuard:AllowInvalidCertificate).");
        var pve = app.Services.GetRequiredService<IOptions<ProxmoxOptions>>().Value;
        if (pve.Enabled && pve.AllowInvalidCertificate && string.IsNullOrWhiteSpace(pve.CertificateThumbprint))
            log.LogWarning("Proxmox : certificat TLS non vérifié (Proxmox:AllowInvalidCertificate). Renseignez plutôt Proxmox:CertificateThumbprint.");
        if (!sec.RequireHttps && !app.Environment.IsDevelopment())
            log.LogWarning("Security:RequireHttps=false : la connexion en HTTP est autorisée en permanence. Préférez l'autorisation temporaire de la page Paramètres.");
        var http = app.Services.GetRequiredService<HttpAccessPolicy>();
        if (http.TemporaryAllowanceActive)
            log.LogWarning("Accès HTTP de test autorisé jusqu'au {Until:u} (par {By}).", http.AllowedUntil, http.AllowedBy);

        try
        {
            app.Services.GetRequiredService<DirectoryService>().TestServiceBind();
            log.LogInformation("Connexion LDAPS OK ({Server}:{Port}) avec le compte de service.", ldap.Server, ldap.Port);
        }
        catch (Exception ex)
        {
            // DirectoryOperationFailedException (AD injoignable, mot de passe...) ou erreur de bibliothèque native.
            log.LogCritical(ex, "Connexion LDAPS impossible au démarrage : {Message}", ex.Message);
            if (ldap.FailFastOnStartup) throw;
        }
    }
}
