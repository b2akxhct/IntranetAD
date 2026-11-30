#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    Installe, met à jour ou reconfigure IntranetAD sous IIS (avec sauvegarde et retour arrière).

.DESCRIPTION
    Étapes, toutes relançables sans dégât :
      1. Prérequis : rôle IIS et Hosting Bundle ASP.NET Core 10 (téléchargé depuis Microsoft, empreinte SHA-512 vérifiée).
      2. Configuration interactive : domaine AD, certificat LDAPS, compte de service (mot de passe vérifié),
         périmètre géré, groupe d'administration, reverse proxy, et en option hCaptcha, VPN WGDashboard, Proxmox VE, Pterodactyl.
         Les réponses sont écrites dans appsettings.Local.json : aucun fichier JSON à éditer à la main.
      3. Déploiement des fichiers, pool et site IIS, droits NTFS, pare-feu, démarrage et vérification.

    Relancé sur une installation existante, le script propose les valeurs actuelles par défaut
    (touche Entrée = conserver). Avant de déployer, il sauvegarde l'installation (application, base,
    configuration), retire les fichiers de l'ancienne version (sauf App_Data, logs et appsettings.Local.json),
    et restaure la sauvegarde si la nouvelle version ne démarre pas.

.PARAMETER ZipPath
    Archive de l'application (par défaut : IntranetAD.zip à côté du script).

.PARAMETER InstallDir
    Dossier d'installation (par défaut : C:\Services\IntranetAD).

.PARAMETER SiteName
    Nom du site et du pool IIS (par défaut : IntranetAD).

.PARAMETER Port
    Port HTTP du site IIS, derrière le reverse proxy (par défaut : 8081).

.PARAMETER SkipPrerequisites
    Ne pas vérifier ni installer IIS et le Hosting Bundle.

.PARAMETER Update
    Mise à jour sans aucune question : la configuration existante (appsettings.Local.json) est réutilisée
    telle quelle, le pool, le site et le pare-feu ne sont pas modifiés. En cas d'échec du démarrage,
    la version précédente est restaurée automatiquement.

.PARAMETER BackupDir
    Dossier des sauvegardes (par défaut : <InstallDir>-sauvegardes, ex. C:\Services\IntranetAD-sauvegardes).

.PARAMETER KeepBackups
    Nombre de sauvegardes conservées (par défaut : 3).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1 -InstallDir D:\Web\Intranet -Port 8090

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1 -Update
#>
[CmdletBinding()]
param(
    [string]$ZipPath = (Join-Path $PSScriptRoot 'IntranetAD.zip'),
    [string]$InstallDir = 'C:\Services\IntranetAD',
    [string]$SiteName = 'IntranetAD',
    [ValidateRange(1, 65535)][int]$Port = 8081,
    [switch]$SkipPrerequisites,
    [switch]$Update,
    [string]$BackupDir = '',
    [ValidateRange(1, 50)][int]$KeepBackups = 3
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest beaucoup plus rapide sans barre de progression
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# =============================================================================================
#  Affichage et questions
# =============================================================================================

function Write-Title([string]$Text) { Write-Host ''; Write-Host "=== $Text ===" -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "  [OK] $Text" -ForegroundColor Green }
function Write-Warn2([string]$Text) { Write-Host "  [!]  $Text" -ForegroundColor Yellow }
function Write-Info([string]$Text) { Write-Host "       $Text" -ForegroundColor Gray }
function Stop-Install([string]$Text) { Write-Host "  [X]  $Text" -ForegroundColor Red; throw $Text }

function Read-Value {
    param([string]$Question, [string]$Default = '', [switch]$Optional, [scriptblock]$Validate)
    while ($true) {
        $prompt = if ($Default) { "$Question [$Default]" } else { $Question }
        $value = Read-Host "  $prompt"
        if ([string]::IsNullOrWhiteSpace($value)) { $value = $Default }
        $value = "$value".Trim()
        if (-not $value) {
            if ($Optional) { return '' }
            Write-Warn2 'Valeur obligatoire.'
            continue
        }
        if ($Validate) {
            $problem = & $Validate $value
            if ($problem) { Write-Warn2 $problem; continue }
        }
        return $value
    }
}

function Read-YesNo([string]$Question, [bool]$Default = $true) {
    $suffix = if ($Default) { '[O/n]' } else { '[o/N]' }
    while ($true) {
        $answer = ("" + (Read-Host "  $Question $suffix")).Trim().ToLowerInvariant()
        if (-not $answer) { return $Default }
        if ($answer -in @('o', 'oui', 'y', 'yes')) { return $true }
        if ($answer -in @('n', 'non', 'no')) { return $false }
    }
}

# Saisie masquée. Retourne $null si l'utilisateur garde la valeur existante (Entrée).
function Read-Secret([string]$Question, [bool]$HasExisting) {
    $prompt = if ($HasExisting) { "$Question (Entrée = conserver l'actuel)" } else { $Question }
    while ($true) {
        $secure = Read-Host "  $prompt" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        if ($plain) { return $plain }
        if ($HasExisting) { return $null }
        Write-Warn2 'Valeur obligatoire.'
    }
}

function Test-Dn([string]$Value) {
    if ($Value -notmatch '^(?i)([a-z][a-z0-9-]*=[^,]+)(,[a-z][a-z0-9-]*=[^,]+)*$') { return 'Format attendu : OU=…,DC=…,DC=…' }
}

# =============================================================================================
#  Configuration existante (relance / mise à jour)
# =============================================================================================

function Read-JsonFile([string]$Path) {
    if (Test-Path $Path) {
        try { return (Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json) }
        catch { Write-Warn2 "Fichier illisible, ignoré : $Path ($($_.Exception.Message))" }
    }
    return $null
}

function Get-JsonValue($Object, [string]$Path) {
    $current = $Object
    foreach ($key in $Path.Split('.')) {
        if ($null -eq $current) { return $null }
        $prop = $current.PSObject.Properties[$key]
        if (-not $prop) { return $null }
        $current = $prop.Value
    }
    return $current
}

# Valeur actuelle : appsettings.Local.json d'abord, sinon l'ancien appsettings.json installé
# (les versions précédentes y mettaient les valeurs du site).
function Get-Current([string]$Path) {
    foreach ($source in @($script:ExistingLocal, $script:ExistingAppSettings)) {
        $v = Get-JsonValue $source $Path
        if ($null -ne $v -and "$v" -ne '' -and -not ($v -is [array] -and $v.Count -eq 0)) { return $v }
    }
    return $null
}

function ConvertTo-OrderedHashtable($Object) {
    $table = [ordered]@{}
    if ($null -ne $Object) { foreach ($p in $Object.PSObject.Properties) { $table[$p.Name] = $p.Value } }
    return $table
}

# =============================================================================================
#  Active Directory
# =============================================================================================

# Échappement d'une valeur dans un filtre LDAP (RFC 4515).
function ConvertTo-LdapFilterValue([string]$Value) {
    return $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')
}

function Find-AdDn([string]$Filter, [string]$SearchRoot) {
    try {
        $searcher = New-Object DirectoryServices.DirectorySearcher([adsi]"LDAP://$SearchRoot", $Filter)
        $searcher.PageSize = 10
        $result = $searcher.FindOne()
        if ($result) { return [string]$result.Properties['distinguishedname'][0] }
    }
    catch { Write-Warn2 "Recherche AD impossible : $($_.Exception.Message)" }
    return $null
}

function Test-AdObject([string]$Dn) {
    try { return [adsi]::Exists("LDAP://$Dn") } catch { return $false }
}

function Test-AdCredential([string]$DnsDomain, [string]$Sam, [string]$Password) {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $context = New-Object DirectoryServices.AccountManagement.PrincipalContext('Domain', $DnsDomain)
    try { return $context.ValidateCredentials($Sam, $Password) } finally { $context.Dispose() }
}

function Get-LdapsCertificate([string]$Server, [int]$LdapPort) {
    $tcp = New-Object Net.Sockets.TcpClient
    $ssl = $null
    try {
        $wait = $tcp.BeginConnect($Server, $LdapPort, $null, $null)
        if (-not $wait.AsyncWaitHandle.WaitOne(5000)) { throw "pas de réponse sur le port $LdapPort" }
        $tcp.EndConnect($wait)
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { $true })
        # Versions TLS explicites : sans cela, Windows PowerShell 5.1 peut ne proposer que TLS 1.0,
        # que Proxmox (et tout serveur récent) refuse. TLS 1.0/1.1 restent proposés pour les vieux DC.
        $protocols = [Security.Authentication.SslProtocols]'Tls, Tls11, Tls12'
        $ssl.AuthenticateAsClient($Server, (New-Object Security.Cryptography.X509Certificates.X509CertificateCollection), $protocols, $false)
        return New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        $tcp.Close()
    }
}

function Get-CertificateNames($Cert) {
    $names = New-Object System.Collections.Generic.List[string]
    $san = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
    if ($san) {
        # Texte localisé : « DNS Name=… » en anglais, « Nom DNS=… » en français.
        foreach ($part in ($san.Format($false) -split ',\s*')) {
            if ($part -match '(?i)dns[^=]*=\s*(.+)$') { $names.Add($Matches[1].Trim()) }
        }
    }
    $cn = $Cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
    if ($cn -and -not $names.Contains($cn)) { $names.Add($cn) }
    return , $names.ToArray()
}

function Get-Sha256Thumbprint($Cert) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (($sha.ComputeHash($Cert.RawData) | ForEach-Object { $_.ToString('X2') }) -join '') }
    finally { $sha.Dispose() }
}

# Appel de l'API Proxmox VE, avec épinglage facultatif du certificat (auto-signé par défaut sur Proxmox).
function Invoke-PveApi([string]$BaseUrl, [string]$Path, [string]$Authorization, [string]$Thumbprint) {
    if (-not ('IntranetAdPin' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class IntranetAdPin
{
    public static string Expected;
    public static bool Validate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None) return true;
        if (string.IsNullOrEmpty(Expected) || cert == null) return false;
        using (var sha = SHA256.Create())
        {
            return BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "") == Expected;
        }
    }
}
'@
    }
    [IntranetAdPin]::Expected = $Thumbprint
    $previous = [Net.ServicePointManager]::ServerCertificateValidationCallback
    [Net.ServicePointManager]::ServerCertificateValidationCallback =
        [Delegate]::CreateDelegate([Net.Security.RemoteCertificateValidationCallback], [IntranetAdPin].GetMethod('Validate'))
    try {
        $r = Invoke-RestMethod -Uri ($BaseUrl.TrimEnd('/') + '/api2/json/' + $Path) -Headers @{ Authorization = $Authorization } -TimeoutSec 15 -UseBasicParsing
        return $r.data
    }
    finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $previous }
}

# =============================================================================================
#  Prérequis
# =============================================================================================

function Install-IisRole {
    if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
        $features = Get-WindowsFeature -Name Web-Server, Web-Mgmt-Console
        if ($features | Where-Object { -not $_.Installed }) {
            Write-Info 'Installation du rôle IIS…'
            $r = Install-WindowsFeature -Name Web-Server, Web-Mgmt-Console
            if (-not $r.Success) { Stop-Install 'Installation du rôle IIS échouée.' }
            if ($r.RestartNeeded -eq 'Yes') { Write-Warn2 'Un redémarrage de Windows sera nécessaire.' }
        }
    }
    else {
        # Windows 10/11 (poste de test)
        $state = Get-WindowsOptionalFeature -Online -FeatureName IIS-WebServerRole
        if ($state.State -ne 'Enabled') {
            Write-Info 'Activation d''IIS…'
            Enable-WindowsOptionalFeature -Online -FeatureName IIS-WebServerRole, IIS-WebServer, IIS-ManagementConsole -All -NoRestart | Out-Null
        }
    }
    Write-Ok 'IIS installé.'
}

function Test-HostingBundle {
    Import-Module WebAdministration -ErrorAction Stop
    $module = Get-WebGlobalModule -Name AspNetCoreModuleV2 -ErrorAction SilentlyContinue
    $dotnet = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
    $runtime = $false
    if (Test-Path $dotnet) { $runtime = [bool](& $dotnet --list-runtimes 2>$null | Select-String -SimpleMatch 'Microsoft.AspNetCore.App 10.') }
    return ($module -and $runtime)
}

function Install-HostingBundle {
    Write-Info 'Recherche de la dernière version du Hosting Bundle ASP.NET Core 10 (site de Microsoft)…'
    $metadata = Invoke-RestMethod -Uri 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json' -UseBasicParsing
    $release = $metadata.releases | Where-Object { $_.'aspnetcore-runtime' } | Select-Object -First 1
    $file = $release.'aspnetcore-runtime'.files | Where-Object { $_.name -eq 'dotnet-hosting-win.exe' } | Select-Object -First 1
    if (-not $file) { Stop-Install 'Hosting Bundle introuvable dans les métadonnées de Microsoft.' }

    $installer = Join-Path $env:TEMP "dotnet-hosting-$($release.'aspnetcore-runtime'.version)-win.exe"
    Write-Info "Téléchargement de la version $($release.'aspnetcore-runtime'.version)…"
    Invoke-WebRequest -Uri $file.url -OutFile $installer -UseBasicParsing

    $hash = (Get-FileHash -Path $installer -Algorithm SHA512).Hash
    if ($hash -ne $file.hash.ToUpperInvariant()) {
        Remove-Item $installer -Force
        Stop-Install 'Empreinte SHA-512 du Hosting Bundle incorrecte : fichier supprimé, installation annulée.'
    }
    Write-Ok 'Empreinte SHA-512 vérifiée.'

    Write-Info 'Installation silencieuse…'
    $p = Start-Process -FilePath $installer -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
    Remove-Item $installer -Force -ErrorAction SilentlyContinue
    if ($p.ExitCode -notin @(0, 3010)) { Stop-Install "Installation du Hosting Bundle échouée (code $($p.ExitCode))." }
    if ($p.ExitCode -eq 3010) { Write-Warn2 'Un redémarrage de Windows est recommandé.' }

    Write-Info 'Redémarrage des services IIS…'
    & net stop was /y | Out-Null
    & net start w3svc | Out-Null
    Write-Ok 'Hosting Bundle installé.'
}

# =============================================================================================
#  Déploiement : archive, pool, sauvegarde, restauration
# =============================================================================================

# Date de génération de l'archive (celle d'IntranetAD.dll), ou $null si ce n'est pas une archive IntranetAD.
function Get-PackageDate([string]$Path) {
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($Path)
        try {
            $entry = $zip.Entries | Where-Object { $_.FullName -eq 'IntranetAD.dll' } | Select-Object -First 1
            if ($entry) { return $entry.LastWriteTime.LocalDateTime }
        }
        finally { $zip.Dispose() }
    }
    catch { }
    return $null
}

function Stop-SitePool {
    if (-not (Test-Path "IIS:\AppPools\$SiteName")) { return }
    if ((Get-WebAppPoolState -Name $SiteName).Value -eq 'Started') {
        Write-Info 'Arrêt du pool IIS…'
        Stop-WebAppPool -Name $SiteName -ErrorAction SilentlyContinue
    }
    # Attendre la fin du processus w3wp, qui verrouille IntranetAD.dll et la base.
    for ($i = 0; $i -lt 60; $i++) {
        $workers = @(Get-ChildItem "IIS:\AppPools\$SiteName\WorkerProcesses" -ErrorAction SilentlyContinue)
        if ((Get-WebAppPoolState -Name $SiteName).Value -eq 'Stopped' -and $workers.Count -eq 0) { return }
        Start-Sleep -Milliseconds 500
    }
    Write-Warn2 'Le pool IIS tarde à s''arrêter.'
}

function Start-SitePool {
    Start-WebAppPool -Name $SiteName -ErrorAction SilentlyContinue
    if ((Get-WebsiteState -Name $SiteName).Value -ne 'Started') { Start-Website -Name $SiteName }
}

function Test-SiteHealth {
    for ($i = 0; $i -lt 10; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "http://localhost:$Port/health" -UseBasicParsing -TimeoutSec 15
            if ($r.StatusCode -eq 200) { return $true }
        }
        catch { }
        Start-Sleep -Seconds 2
    }
    return $false
}

# SID : *S-1-5-32-544 = Administrateurs, *S-1-5-18 = Système (valables quelle que soit la langue de Windows)
function Set-InstallAcl {
    $pool = "IIS AppPool\$SiteName"
    $failed = $false
    & icacls $InstallDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "${pool}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { $failed = $true }
    foreach ($dir in 'App_Data', 'logs') {
        & icacls (Join-Path $InstallDir $dir) /grant "${pool}:(OI)(CI)M" | Out-Null
        if ($LASTEXITCODE -ne 0) { $failed = $true }
    }
    if (Test-Path $localJsonPath) {
        & icacls $localJsonPath /inheritance:r /grant:r '*S-1-5-32-544:F' "${pool}:R" | Out-Null
        if ($LASTEXITCODE -ne 0) { $failed = $true }
    }
    if ($failed) { Write-Warn2 'icacls a signalé une erreur : vérifiez les droits du dossier.' }
    else { Write-Ok 'Droits NTFS appliqués (secrets lisibles par le pool et les administrateurs seulement).' }
}

# Vide le dossier d'installation, sauf les éléments dont le nom correspond à $Keep (jokers acceptés).
function Clear-InstallDir([string[]]$Keep) {
    if ($InstallDir.Length -le 3) { Stop-Install "Dossier d'installation refusé : $InstallDir" }
    Get-ChildItem -LiteralPath $InstallDir -Force | Where-Object {
        $name = $_.Name
        -not ($Keep | Where-Object { $name -like $_ })
    } | Remove-Item -Recurse -Force
}

# Copie complète de l'installation (sans les logs) dans un dossier horodaté, réservé aux administrateurs
# car il contient appsettings.Local.json. Conserve les $KeepBackups plus récentes.
function Backup-Install {
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    & icacls $BackupDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    $dest = Join-Path $BackupDir (Get-Date -Format 'yyyyMMdd-HHmmss')
    & robocopy.exe $InstallDir $dest /E /XD (Join-Path $InstallDir 'logs') /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) {
        Start-SitePool
        Stop-Install "Sauvegarde impossible (robocopy, code $LASTEXITCODE) : rien n'a été modifié, le site a été redémarré."
    }
    Get-ChildItem -LiteralPath $BackupDir -Directory | Where-Object { $_.Name -match '^\d{8}-\d{6}$' } |
        Sort-Object Name -Descending | Select-Object -Skip $KeepBackups | Remove-Item -Recurse -Force
    return $dest
}

function Restore-Install([string]$From) {
    Write-Info "Restauration de $From…"
    Stop-SitePool
    Clear-InstallDir @('logs')
    & robocopy.exe $From $InstallDir /E /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { Write-Warn2 "Restauration incomplète (robocopy, code $LASTEXITCODE) : copiez $From vers $InstallDir à la main." }
    New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'logs') | Out-Null
    Set-InstallAcl
}

# =============================================================================================
#  Début
# =============================================================================================

Write-Host ''
if ($Update) { Write-Host '  IntranetAD — mise à jour rapide (-Update)' -ForegroundColor White }
else { Write-Host '  IntranetAD — installation / mise à jour' -ForegroundColor White }

if (-not (Test-Path $ZipPath)) { Stop-Install "Archive introuvable : $ZipPath (copiez IntranetAD.zip à côté du script, ou utilisez -ZipPath)." }
$ZipPath = (Resolve-Path $ZipPath).Path
Unblock-File -Path $ZipPath -ErrorAction SilentlyContinue
$packageDate = Get-PackageDate $ZipPath
if (-not $packageDate) { Stop-Install "Archive invalide : $ZipPath ne contient pas IntranetAD.dll à sa racine." }

$InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
if (-not $BackupDir) { $BackupDir = "$InstallDir-sauvegardes" }
$BackupDir = [IO.Path]::GetFullPath($BackupDir).TrimEnd('\')
if ($BackupDir -ieq $InstallDir -or $BackupDir.StartsWith("$InstallDir\", [StringComparison]::OrdinalIgnoreCase)) {
    Stop-Install 'Le dossier des sauvegardes ne peut pas se trouver dans le dossier d''installation (il serait vidé à la mise à jour).'
}
# L'archive ne doit pas être effacée par le nettoyage du dossier d'installation.
if ($ZipPath.StartsWith("$InstallDir\", [StringComparison]::OrdinalIgnoreCase)) {
    $zipCopy = Join-Path $env:TEMP 'IntranetAD-maj.zip'
    Copy-Item -LiteralPath $ZipPath -Destination $zipCopy -Force
    $ZipPath = $zipCopy
}

$localJsonPath = Join-Path $InstallDir 'appsettings.Local.json'
$script:ExistingLocal = Read-JsonFile $localJsonPath
$script:ExistingAppSettings = Read-JsonFile (Join-Path $InstallDir 'appsettings.json')
$installedDll = Join-Path $InstallDir 'IntranetAD.dll'
$isUpdate = Test-Path $installedDll

Write-Host "  Dossier : $InstallDir" -ForegroundColor Gray
Write-Info "Archive        : version du $($packageDate.ToString('dd/MM/yyyy HH:mm'))"
if ($isUpdate) {
    Write-Info "Version actuelle : du $((Get-Item $installedDll).LastWriteTime.ToString('dd/MM/yyyy HH:mm'))"
    if (-not $Update) { Write-Info 'Installation existante : les valeurs actuelles sont proposées par défaut (Entrée = conserver).' }
}

# ---------------------------------------------------------------------------------------------
Write-Title '1/6  Prérequis'
if ($SkipPrerequisites) {
    Write-Info 'Ignorés (-SkipPrerequisites).'
    Import-Module WebAdministration
}
else {
    Install-IisRole
    if (Test-HostingBundle) { Write-Ok 'Hosting Bundle ASP.NET Core 10 déjà installé.' }
    else { Install-HostingBundle }
}
Import-Module WebAdministration

$sitePath = "IIS:\Sites\$SiteName"
$poolPath = "IIS:\AppPools\$SiteName"
# Site existant : reprendre son port, sauf si -Port est donné explicitement.
if (-not $PSBoundParameters.ContainsKey('Port') -and (Test-Path $sitePath)) {
    $binding = Get-WebBinding -Name $SiteName -Protocol http -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($binding -and $binding.bindingInformation -match ':(\d+):') { $Port = [int]$Matches[1] }
}
Write-Info "Site IIS : $SiteName   Port : $Port"

# ---------------------------------------------------------------------------------------------
if ($Update) {
    Write-Title '2-3/6  Configuration'
    if (-not $isUpdate) { Stop-Install "Aucune installation dans $InstallDir : lancez le script sans -Update." }
    if (-not (Test-Path $sitePath)) { Stop-Install "Site IIS « $SiteName » introuvable : lancez le script sans -Update, ou précisez -SiteName." }
    $required = 'Ldap.Server', 'Ldap.BindDn', 'Ldap.BindPassword', 'Ldap.RootDn', 'Ldap.ManagedBaseDn', 'Access.AdminGroups'
    $missing = @($required | Where-Object {
            $v = Get-JsonValue $script:ExistingLocal $_
            $null -eq $v -or "$v" -eq ''
        })
    if ($missing.Count -gt 0) {
        Stop-Install "appsettings.Local.json incomplet ($($missing -join ', ')). Lancez le script une fois sans -Update : il reprend les valeurs actuelles et complète ce fichier. Rien n'a été modifié."
    }
    $adminGroupDn = [string](@(Get-JsonValue $script:ExistingLocal 'Access.AdminGroups') | Select-Object -First 1)
    $proxies = @(Get-JsonValue $script:ExistingLocal 'Security.KnownProxies' | Where-Object { $_ })
    Write-Ok 'Configuration actuelle conservée telle quelle (appsettings.Local.json).'
    if ((Get-JsonValue $script:ExistingLocal 'Security.RequireHttps') -eq $false) {
        Write-Warn2 'Security:RequireHttps=false : le HTTP est autorisé en permanence. Relancez sans -Update pour retirer ce réglage.'
    }
}
else {
    Write-Title '2/6  Active Directory'

    $adModule = [bool](Get-Module -ListAvailable -Name ActiveDirectory)
    $domain = $null
    if ($adModule) {
        Import-Module ActiveDirectory
        try { $domain = Get-ADDomain } catch { $domain = $null }
    }

    $defaultRoot = Get-Current 'Ldap.RootDn'
    if (-not $defaultRoot -and $domain) { $defaultRoot = $domain.DistinguishedName }
    $rootDn = Read-Value 'DN racine du domaine' $defaultRoot -Validate { param($v) Test-Dn $v }
    $dnsDomain = (($rootDn -split ',') | Where-Object { $_ -match '^(?i)DC=' } | ForEach-Object { $_.Substring(3) }) -join '.'
    $netbios = if ($domain) { $domain.NetBIOSName } else { $env:USERDOMAIN }
    Write-Info "Domaine : $dnsDomain (NetBIOS : $netbios)"

    # --- Serveur LDAPS et certificat ---
    $isDc = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
    $fqdn = ([System.Net.Dns]::GetHostEntry([string]$env:COMPUTERNAME)).HostName
    $defaultServer = Get-Current 'Ldap.Server'
    if (-not $defaultServer) {
        if ($isDc) { $defaultServer = $fqdn }
        elseif ($adModule) { try { $defaultServer = (Get-ADDomainController -Discover).HostName[0] } catch { } }
    }
    $ldapServer = Read-Value 'Contrôleur de domaine (LDAPS, port 636)' $defaultServer
    $thumbprint = ''

    while ($true) {
        try {
            $cert = Get-LdapsCertificate $ldapServer 636
            break
        }
        catch {
            Write-Warn2 "LDAPS injoignable sur ${ldapServer}:636 : $($_.Exception.Message)"
            Write-Info 'LDAPS doit être actif sur le contrôleur de domaine (certificat installé). Voir le guide, « Préparer l''AD ».'
            if (-not (Read-YesNo 'Essayer un autre serveur ?' $true)) { Stop-Install 'LDAPS est indispensable.' }
            $ldapServer = Read-Value 'Contrôleur de domaine' $ldapServer
        }
    }

    $names = Get-CertificateNames $cert
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $trusted = $chain.Build($cert)
    $selfSigned = $cert.Subject -eq $cert.Issuer
    $daysLeft = [int]($cert.NotAfter - (Get-Date)).TotalDays

    Write-Info "Certificat : $($cert.Subject)"
    Write-Info "Émetteur   : $($cert.Issuer)"
    Write-Info "Noms       : $($names -join ', ')"
    Write-Info "Expire le  : $($cert.NotAfter.ToString('dd/MM/yyyy')) (dans $daysLeft jours)"
    if ($daysLeft -lt 60) { Write-Warn2 "Le certificat LDAPS expire dans $daysLeft jours." }

    $nameMatches = $names -contains $ldapServer
    if ($trusted -and -not $nameMatches -and $names.Count -gt 0) {
        $candidate = $names | Where-Object { $_ -notmatch '\*' } | Select-Object -First 1
        if ($candidate -and (Read-YesNo "Le certificat est valide pour « $candidate » mais pas pour « $ldapServer ». Utiliser « $candidate » (recommandé) ?" $true)) {
            $ldapServer = $candidate
            $nameMatches = $true
        }
    }
    if ($trusted -and $nameMatches) {
        Write-Ok 'Certificat de confiance et nom correct : vérification standard, renouvellements transparents.'
    }
    else {
        $thumbprint = Get-Sha256Thumbprint $cert
        $why = if ($selfSigned) { 'certificat auto-signé' } elseif (-not $trusted) { 'émetteur non approuvé par ce serveur' } else { 'nom du serveur absent du certificat' }
        Write-Warn2 "Épinglage du certificat par son empreinte ($why)."
        Write-Info 'À chaque renouvellement du certificat, relancez ce script pour mettre l''empreinte à jour.'
    }

    # --- Compte de service ---
    Write-Host ''
    Write-Info 'Compte de service : compte AD dédié avec lequel le portail lit et modifie l''annuaire.'
    $currentBindDn = Get-Current 'Ldap.BindDn'
    $defaultSam = ''
    if ($currentBindDn) {
        $found = Find-AdDn "(distinguishedName=$(ConvertTo-LdapFilterValue $currentBindDn))" $rootDn
        if ($found) { $defaultSam = ([adsi]"LDAP://$found").sAMAccountName }
    }
    $bindDn = $null
    while (-not $bindDn) {
        $sam = Read-Value 'Identifiant du compte de service (sAMAccountName)' $defaultSam -Validate {
            param($v) if ($v -notmatch '^[A-Za-z0-9._$-]{1,64}$') { 'Identifiant invalide.' }
        }
        $bindDn = Find-AdDn "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$sam))" $rootDn
        if (-not $bindDn) {
            Write-Warn2 "Compte « $sam » introuvable dans $rootDn."
            if (Read-YesNo 'Saisir son DN complet à la main ?' $false) { $bindDn = Read-Value 'DN du compte de service' -Validate { param($v) Test-Dn $v } }
        }
    }
    Write-Ok "Compte : $bindDn"

    $existingPassword = Get-Current 'Ldap.BindPassword'
    $bindPassword = $null
    for ($try = 1; $try -le 3 -and -not $bindPassword; $try++) {
        $candidate = Read-Secret "Mot de passe de $sam" ([bool]$existingPassword)
        if ($null -eq $candidate) { $candidate = $existingPassword }
        if (Test-AdCredential $dnsDomain $sam $candidate) { $bindPassword = $candidate; Write-Ok 'Mot de passe vérifié auprès de l''AD.' }
        else { Write-Warn2 'Identifiants refusés par l''AD (mot de passe faux, compte désactivé ou verrouillé).' }
    }
    if (-not $bindPassword) { Stop-Install 'Mot de passe du compte de service non validé.' }

    # --- Périmètre géré ---
    Write-Host ''
    Write-Info 'Périmètre géré : OU dont le portail peut administrer le contenu (comptes, groupes, sous-OU). Rien en dehors.'
    $defaultManaged = Get-Current 'Ldap.ManagedBaseDn'
    if (-not $defaultManaged) { $defaultManaged = "OU=Intranet,$rootDn" }
    $managedDn = $null
    while (-not $managedDn) {
        $candidate = Read-Value 'DN de l''OU gérée' $defaultManaged -Validate { param($v) Test-Dn $v }
        if ($candidate -notmatch [regex]::Escape($rootDn) + '$') { Write-Warn2 "L'OU doit se trouver dans $rootDn."; continue }
        if (Test-AdObject $candidate) { $managedDn = $candidate; break }
        if (Read-YesNo "L'OU « $candidate » n'existe pas. La créer ?" $true) {
            $rdn, $parent = $candidate -split ',', 2
            try {
                $ou = ([adsi]"LDAP://$parent").Create('organizationalUnit', $rdn)
                $ou.SetInfo()
                $managedDn = $candidate
                Write-Ok "OU créée : $candidate"
            }
            catch { Write-Warn2 "Création impossible : $($_.Exception.Message)" }
        }
    }

    # --- Groupe d'administration du portail ---
    Write-Host ''
    Write-Info 'Groupe d''administration : ses membres (y compris imbriqués) ont tous les droits sur le portail.'
    $currentAdmin = @(Get-Current 'Access.AdminGroups') | Select-Object -First 1
    $defaultAdminName = if ($currentAdmin) { ($currentAdmin -split ',')[0] -replace '^(?i)CN=', '' } else { 'Intranet-Admins' }
    $adminGroupDn = $null
    while (-not $adminGroupDn) {
        $groupName = Read-Value 'Nom du groupe d''administration' $defaultAdminName
        $g = ConvertTo-LdapFilterValue $groupName
        $adminGroupDn = Find-AdDn "(&(objectCategory=group)(|(sAMAccountName=$g)(cn=$g)))" $rootDn
        if (-not $adminGroupDn -and (Read-YesNo "Groupe « $groupName » introuvable. Le créer dans $managedDn ?" $true)) {
            try {
                $group = ([adsi]"LDAP://$managedDn").Create('group', "CN=$groupName")
                $group.Put('sAMAccountName', $groupName)
                $group.Put('groupType', -2147483646)   # global, sécurité
                $group.Put('description', 'Administrateurs du portail IntranetAD')
                $group.SetInfo()
                $adminGroupDn = "CN=$groupName,$managedDn"
                Write-Ok "Groupe créé : $adminGroupDn"
                $me = Find-AdDn "(&(objectCategory=person)(sAMAccountName=$($env:USERNAME)))" $rootDn
                $who = Read-Value 'Compte à ajouter au groupe (identifiant, vide = aucun)' $env:USERNAME -Optional
                if ($who) {
                    $whoDn = if ($who -eq $env:USERNAME) { $me } else { Find-AdDn "(&(objectCategory=person)(sAMAccountName=$who))" $rootDn }
                    if ($whoDn) { ([adsi]"LDAP://$adminGroupDn").Add("LDAP://$whoDn"); Write-Ok "$who ajouté au groupe." }
                    else { Write-Warn2 "Compte « $who » introuvable : ajoutez-le plus tard." }
                }
            }
            catch { Write-Warn2 "Création impossible : $($_.Exception.Message)" }
        }
    }
    Write-Ok "Groupe d'administration : $adminGroupDn"

    # --- Délégation (facultatif) ---
    if (Get-Command dsacls.exe -ErrorAction SilentlyContinue) {
        Write-Host ''
        Write-Info "Délégation : donne au compte de service les droits nécessaires sur $managedDn uniquement"
        Write-Info '(créer/supprimer comptes, groupes et OU ; modifier leurs attributs ; réinitialiser les mots de passe ; protéger les OU).'
        if (Read-YesNo 'Appliquer cette délégation maintenant ? (à faire une fois)' (-not $isUpdate)) {
            $sa = "$netbios\$sam"
            $commands = @(
                @('/I:T', '/G', "${sa}:CCDC;user", "${sa}:CCDC;group", "${sa}:CCDC;organizationalUnit"),
                @('/I:S', '/G', "${sa}:RPWP;;user", "${sa}:CA;Reset Password;user"),
                @('/I:S', '/G', "${sa}:RPWP;;group"),
                @('/I:S', '/G', "${sa}:RPWP;;organizationalUnit", "${sa}:RCWD;;organizationalUnit")
            )
            $okCount = 0
            foreach ($dsArgs in $commands) {
                & dsacls.exe $managedDn @dsArgs | Out-Null
                if ($LASTEXITCODE -eq 0) { $okCount++ } else { Write-Warn2 "dsacls a échoué ($($dsArgs -join ' '))." }
            }
            if ($okCount -eq $commands.Count) { Write-Ok 'Délégation appliquée.' }
            Write-Info 'Pour gérer les membres d''un groupe situé hors de l''OU : dsacls "<DN du groupe>" /G "<DOMAINE>\<compte>:RPWP;member"'
        }
    }

    # --- Machines (ordinateurs du domaine) ---
    Write-Host ''
    Write-Info 'Machines : le portail affiche les ordinateurs du domaine, permet de les attribuer à un compte (« Géré par »)'
    Write-Info 'et de les déplacer, entre l''OU gérée et les conteneurs indiqués ici (ex. CN=Computers, où arrivent les PC joints au domaine).'
    $currentContainers = @(Get-Current 'Ldap.ComputerContainers') | Where-Object { $_ }
    $defaultComputers = "CN=Computers,$rootDn"
    $defaultContainersText = if ($currentContainers.Count -gt 0) { $currentContainers -join '; ' } elseif (Test-AdObject $defaultComputers) { $defaultComputers } else { '-' }
    $containersText = Read-Value 'Conteneurs d''ordinateurs gérables en plus de l''OU gérée (séparés par « ; », « - » = aucun)' $defaultContainersText -Validate {
        param($v)
        if ($v.Trim() -eq '-') { return }
        foreach ($d in ($v -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            $problem = Test-Dn $d
            if ($problem) { return "$d : $problem" }
            if ($d -notmatch [regex]::Escape($rootDn) + '$') { return "$d n'est pas dans $rootDn." }
            if (-not (Test-AdObject $d)) { return "Conteneur introuvable : $d" }
        }
    }
    $computerContainers = @(if ($containersText.Trim() -ne '-') { $containersText -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ } })

    if (Get-Command dsacls.exe -ErrorAction SilentlyContinue) {
        Write-Info 'Droits ciblés pour les ordinateurs : créer/supprimer (déplacement) et écrire « Géré par » uniquement.'
        Write-Info '(Volontairement pas « toutes les propriétés » : écrire n''importe quel attribut d''un ordinateur permet d''en prendre le contrôle.)'
        if (Read-YesNo 'Appliquer ces droits sur les ordinateurs ? (à faire une fois)' (-not $isUpdate)) {
            $sa = "$netbios\$sam"
            $okCount = 0; $total = 0
            foreach ($target in @($managedDn) + $computerContainers) {
                foreach ($dsArgs in @(
                        @('/I:T', '/G', "${sa}:CCDC;computer"),
                        @('/I:S', '/G', "${sa}:RPWP;managedBy;computer"))) {
                    $total++
                    & dsacls.exe $target @dsArgs | Out-Null
                    if ($LASTEXITCODE -eq 0) { $okCount++ } else { Write-Warn2 "dsacls a échoué sur $target ($($dsArgs -join ' '))." }
                }
            }
            if ($okCount -eq $total) { Write-Ok 'Droits sur les ordinateurs appliqués.' }
        }
    }

    # ---------------------------------------------------------------------------------------------
    Write-Title '3/6  Accès, sécurité et options'

    $defaultTitle = Get-Current 'Portal.Title'; if (-not $defaultTitle) { $defaultTitle = 'Intranet' }
    $portalTitle = Read-Value 'Nom affiché du portail' $defaultTitle
    $defaultTz = Get-Current 'Portal.TimeZone'; if (-not $defaultTz) { $defaultTz = (Get-TimeZone).Id }
    $timeZone = Read-Value 'Fuseau horaire' $defaultTz

    Write-Host ''
    Write-Info 'Reverse proxy : machine qui publie le portail en HTTPS et transmet les requêtes à IIS.'
    Write-Info 'Son IP est la seule autorisée par le pare-feu, et la seule dont les en-têtes X-Forwarded-* sont crus.'
    $defaultProxies = (@(Get-Current 'Security.KnownProxies') | Where-Object { $_ }) -join ', '
    $proxyText = Read-Value 'IP du ou des reverse proxies (séparées par des virgules, vide = aucun pour l''instant)' $defaultProxies -Optional -Validate {
        param($v)
        foreach ($ip in ($v -split '[,; ]+' | Where-Object { $_ })) {
            $parsed = $null
            if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsed)) { return "Adresse IP invalide : $ip" }
        }
    }
    $proxies = @($proxyText -split '[,; ]+' | Where-Object { $_ })

    # --- hCaptcha (facultatif) ---
    Write-Host ''
    $hasCaptcha = [bool](Get-Current 'HCaptcha.SiteKey')
    $captchaSite = ''; $captchaSecret = ''
    if (Read-YesNo 'Protéger la page de connexion avec hCaptcha ? (facultatif)' $hasCaptcha) {
        $captchaSite = Read-Value 'hCaptcha : clé de site (site key)' ([string](Get-Current 'HCaptcha.SiteKey'))
        $s = Read-Secret 'hCaptcha : secret' ([bool](Get-Current 'HCaptcha.Secret'))
        $captchaSecret = if ($null -eq $s) { [string](Get-Current 'HCaptcha.Secret') } else { $s }
    }

    # --- VPN WGDashboard (facultatif) ---
    Write-Host ''
    $hasVpn = [bool](Get-Current 'WireGuard.BaseUrl')
    $wgUrl = ''; $wgKey = ''; $wgDefault = ''
    if (Read-YesNo 'Gérer les accès VPN WireGuard via WGDashboard ? (facultatif)' $hasVpn) {
        $wgUrl = Read-Value 'Adresse de WGDashboard (ex. http://wg.exemple.local:10086)' ([string](Get-Current 'WireGuard.BaseUrl')) -Validate {
            param($v) if ($v -notmatch '^https?://[^/\s]+') { 'Adresse http(s)://… attendue.' }
        }
        $existingKey = [string](Get-Current 'WireGuard.ApiKey')
        while ($true) {
            $k = Read-Secret 'Clé API WGDashboard (Settings → API Keys)' ([bool]$existingKey)
            $wgKey = if ($null -eq $k) { $existingKey } else { $k }
            try {
                $r = Invoke-RestMethod -Uri ($wgUrl.TrimEnd('/') + '/api/getWireguardConfigurations') -Headers @{ 'wg-dashboard-apikey' = $wgKey } -TimeoutSec 10 -UseBasicParsing
                if ($r.status) {
                    $interfaces = @($r.data | ForEach-Object { $_.Name })
                    Write-Ok "WGDashboard joignable. Interfaces : $($interfaces -join ', ')"
                    $d = [string](Get-Current 'WireGuard.DefaultConfiguration'); if (-not $d -and $interfaces.Count -gt 0) { $d = $interfaces[0] }
                    $wgDefault = Read-Value 'Interface proposée par défaut' $d -Optional
                    break
                }
                Write-Warn2 "WGDashboard a refusé la requête : $($r.message)"
            }
            catch { Write-Warn2 "WGDashboard injoignable ou clé refusée : $($_.Exception.Message)" }
            if (-not (Read-YesNo 'Réessayer ? (non = enregistrer quand même)' $true)) { break }
        }
        if ($wgUrl -like 'http://*') { Write-Warn2 'WGDashboard en HTTP : limitez son port au seul serveur du portail (pare-feu du LXC/de la VM).' }
    }

    # --- Pterodactyl (facultatif) ---
    Write-Host ''
    $hasPtero = [bool](Get-Current 'Pterodactyl.BaseUrl')
    $pteroUrl = ''; $pteroKey = ''
    if (Read-YesNo 'Activer la synchronisation des comptes Pterodactyl ? (facultatif)' $hasPtero) {
        $pteroUrl = Read-Value 'Adresse du panel (https://…)' ([string](Get-Current 'Pterodactyl.BaseUrl')) -Validate {
            param($v) if ($v -notmatch '^https://[^/\s]+') { 'Adresse https://… attendue.' }
        }
        $p = Read-Secret 'Clé Application API (ptla_…)' ([bool](Get-Current 'Pterodactyl.ApplicationApiKey'))
        $pteroKey = if ($null -eq $p) { [string](Get-Current 'Pterodactyl.ApplicationApiKey') } else { $p }
    }

    # --- Proxmox VE (facultatif) ---
    Write-Host ''
    $hasPve = [bool](Get-Current 'Proxmox.BaseUrl')
    $pveUrl = ''; $pveTokenId = ''; $pveSecret = ''; $pveRealm = 'ad'; $pveThumb = ''
    if (Read-YesNo 'Intégrer Proxmox VE (état du cluster, synchronisation du royaume AD, comptes désactivés avec l''AD) ? (facultatif)' $hasPve) {
        Write-Info 'Le jeton d''API se crée d''abord sur Proxmox : voir le guide, section « Proxmox VE ».'
        $pveUrl = Read-Value 'Adresse de Proxmox (ex. https://pve.exemple.local:8006)' ([string](Get-Current 'Proxmox.BaseUrl')) -Validate {
            param($v) if ($v -notmatch '^https://[^/\s]+') { 'Adresse https://… attendue.' }
        }
        $pveUrl = $pveUrl.TrimEnd('/')
        $defaultToken = [string](Get-Current 'Proxmox.TokenId'); if (-not $defaultToken) { $defaultToken = 'intranet@pve!portail' }
        $pveTokenId = Read-Value 'Identifiant du jeton (utilisateur@royaume!jeton)' $defaultToken -Validate {
            param($v) if ($v -notmatch '^[^\s@!]+@[A-Za-z][A-Za-z0-9.\-_]*![A-Za-z][A-Za-z0-9.\-_]*$') { 'Format attendu : utilisateur@royaume!jeton' }
        }
        $defaultRealm = [string](Get-Current 'Proxmox.Realm'); if (-not $defaultRealm) { $defaultRealm = 'ad' }
        $pveRealm = Read-Value 'Royaume Proxmox relié à l''AD' $defaultRealm -Validate {
            param($v) if ($v -notmatch '^[A-Za-z][A-Za-z0-9.\-_]{1,31}$') { 'Nom de royaume invalide.' }
        }

        # Certificat : empreinte relevée par l'administrateur sur Proxmox (vérification indépendante du réseau),
        # puis comparée à celle que présente le serveur.
        $pveUri = [Uri]$pveUrl
        Write-Info 'Empreinte SHA-256 du certificat de Proxmox, à relever dans le shell d''un nœud :'
        Write-Info '  f=/etc/pve/local/pveproxy-ssl.pem; [ -f $f ] || f=/etc/pve/local/pve-ssl.pem; openssl x509 -in $f -noout -fingerprint -sha256'
        Write-Info 'Laissez vide seulement si le certificat est reconnu par Windows (ex. Let''s Encrypt via ACME).'
        while ($true) {
            $typed = Read-Value 'Empreinte SHA-256 (les « : » sont acceptés)' ([string](Get-Current 'Proxmox.CertificateThumbprint')) -Optional -Validate {
                param($v) if ((($v -replace '^.*=', '') -replace '[^0-9A-Fa-f]', '').Length -ne 64) { '64 caractères hexadécimaux attendus.' }
            }
            # Ligne openssl collée entière (« sha256 Fingerprint=8E:F9:… ») : seule la partie après « = » compte.
            $pveThumb = (($typed -replace '^.*=', '') -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
            try {
                $pveCert = Get-LdapsCertificate $pveUri.Host $pveUri.Port
                $seen = Get-Sha256Thumbprint $pveCert
                if (-not $pveThumb) {
                    Write-Info "Aucune empreinte : vérification standard par Windows ($($pveCert.Subject))."
                    break
                }
                if ($seen -eq $pveThumb) {
                    Write-Ok "Empreinte confirmée par le serveur ($($pveCert.Subject), expire le $($pveCert.NotAfter.ToString('dd/MM/yyyy')))."
                    Write-Info 'À chaque renouvellement du certificat de Proxmox, relancez ce script avec la nouvelle empreinte.'
                    break
                }
                Write-Warn2 "Le serveur présente une autre empreinte : $seen"
                Write-Info 'Faute de frappe, autre nœud, certificat renouvelé… ou interception : vérifiez avant de continuer.'
                if (-not (Read-YesNo 'Ressaisir l''empreinte ?' $true)) { break }
            }
            catch {
                Write-Info "Contrôle de l'empreinte impossible depuis ce script ($($_.Exception.Message)) : le test du jeton fera foi."
                break
            }
        }

        $existingPveSecret = [string](Get-Current 'Proxmox.TokenSecret')
        while ($true) {
            $s = Read-Secret 'Secret du jeton (affiché une seule fois à sa création)' ([bool]$existingPveSecret)
            $pveSecret = if ($null -eq $s) { $existingPveSecret } else { $s }
            try {
                $auth = "PVEAPIToken=$pveTokenId=$pveSecret"
                $version = Invoke-PveApi $pveUrl 'version' $auth $pveThumb
                $realms = @(Invoke-PveApi $pveUrl 'access/domains' $auth $pveThumb)
                Write-Ok "Proxmox joignable (version $($version.version)). Royaumes : $(($realms | ForEach-Object { $_.realm }) -join ', ')"
                if (-not ($realms | Where-Object { $_.realm -eq $pveRealm })) {
                    Write-Warn2 "Le royaume « $pveRealm » n'existe pas dans Proxmox : créez-le (type Active Directory) ou corrigez son nom."
                }
                else {
                    $pveUsers = @(Invoke-PveApi $pveUrl 'access/users' $auth $pveThumb | Where-Object { $_.userid -like "*@$pveRealm" })
                    Write-Info "$($pveUsers.Count) compte(s) dans le royaume « $pveRealm » (0 = synchronisez-le depuis le portail, page Proxmox)."
                }
                break
            }
            catch { Write-Warn2 "Proxmox injoignable ou jeton refusé : $($_.Exception.Message)" }
            if (-not (Read-YesNo 'Réessayer ? (non = enregistrer quand même)' $true)) { break }
        }
    }
}

# ---------------------------------------------------------------------------------------------
Write-Title '4/6  Déploiement des fichiers'

Stop-SitePool
$backup = $null
if ($isUpdate) {
    Write-Info 'Sauvegarde de la version actuelle (application, base, configuration)…'
    $backup = Backup-Install
    Write-Ok "Sauvegarde : $backup"
}

try {
    # Retirer les fichiers de l'ancienne version : seuls la base, les logs et la configuration du site restent.
    if ($isUpdate) { Clear-InstallDir @('App_Data', 'logs', 'appsettings.Local*.json') }
    New-Item -ItemType Directory -Force -Path $InstallDir, (Join-Path $InstallDir 'App_Data'), (Join-Path $InstallDir 'logs') | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force
}
catch {
    $reason = $_.Exception.Message
    if ($backup) {
        Write-Warn2 "Déploiement échoué : $reason"
        Restore-Install $backup
        Start-SitePool
        Stop-Install 'Déploiement annulé : la version précédente a été restaurée.'
    }
    Stop-Install "Déploiement échoué : $reason"
}
if ($isUpdate) { Write-Ok 'Nouvelle version en place, anciens fichiers retirés (base App_Data, logs et configuration conservés).' }
else { Write-Ok "Fichiers extraits dans $InstallDir." }

if (-not $Update) {
    $dbPath = Join-Path $InstallDir 'App_Data\intranet.sqlite'
    if (-not (Test-Path $dbPath)) {
        $import = Read-Value 'Importer un catalogue d''outils existant (chemin d''un intranet.sqlite, vide = non)' -Optional -Validate {
            param($v) if (-not (Test-Path $v)) { 'Fichier introuvable.' }
        }
        if ($import) { Copy-Item $import $dbPath; Write-Ok 'Catalogue importé.' }
    }

    # --- appsettings.Local.json ---
    $local = ConvertTo-OrderedHashtable $script:ExistingLocal
    function Set-Section([string]$Name, [hashtable]$Values) {
        $section = ConvertTo-OrderedHashtable $local[$Name]
        foreach ($k in $Values.Keys) { $section[$k] = $Values[$k] }
        $local[$Name] = $section
    }
    $local.Remove('//')
    $local.Insert(0, '//', "Configuration de ce site, générée par Install-IntranetAD.ps1 le $(Get-Date -Format 'dd/MM/yyyy HH:mm'). Relancez le script pour la modifier.")

    Set-Section 'Portal' @{ Title = $portalTitle; TimeZone = $timeZone }
    Set-Section 'Ldap' @{
        Server = $ldapServer; Port = 636; CertificateThumbprint = $thumbprint; AllowInvalidCertificate = $false
        BindDn = $bindDn; BindPassword = $bindPassword
        RootDn = $rootDn; UserSearchBaseDn = $rootDn; GroupBaseDn = $rootDn; ManagedBaseDn = $managedDn
        DefaultUpnSuffix = $dnsDomain
        ComputerContainers = @($computerContainers)
    }
    Set-Section 'Access' @{ AdminGroups = @($adminGroupDn) }
    Set-Section 'Security' @{ KnownProxies = @($proxies) }
    if ((Get-JsonValue $script:ExistingLocal 'Security.RequireHttps') -eq $false) {
        Write-Warn2 'La configuration actuelle contient Security:RequireHttps=false : le HTTP est autorisé EN PERMANENCE.'
        Write-Info 'Pour les tests, préférez l''autorisation temporaire de la page Administration → Paramètres.'
        if (Read-YesNo 'Retirer ce réglage (recommandé) ?' $true) { $local['Security'].Remove('RequireHttps') }
    }
    Set-Section 'HCaptcha' @{ SiteKey = $captchaSite; Secret = $captchaSecret }
    Set-Section 'WireGuard' @{ BaseUrl = $wgUrl; ApiKey = $wgKey; DefaultConfiguration = $wgDefault }
    Set-Section 'Pterodactyl' @{ BaseUrl = $pteroUrl; ApplicationApiKey = $pteroKey }
    Set-Section 'Proxmox' @{ BaseUrl = $pveUrl; TokenId = $pveTokenId; TokenSecret = $pveSecret; Realm = $pveRealm; CertificateThumbprint = $pveThumb }

    $json = ConvertTo-Json -InputObject $local -Depth 8
    [IO.File]::WriteAllText($localJsonPath, $json, (New-Object Text.UTF8Encoding($false)))
    Write-Ok "Configuration écrite : $localJsonPath"
}

# ---------------------------------------------------------------------------------------------
Write-Title '5/6  IIS, droits et pare-feu'

if ($Update) {
    Write-Ok "Pool et site IIS « $SiteName » conservés (port $Port)."
}
else {
    if (-not (Test-Path $poolPath)) { New-WebAppPool -Name $SiteName | Out-Null }
    Set-ItemProperty $poolPath -Name managedRuntimeVersion -Value ''
    Set-ItemProperty $poolPath -Name startMode -Value AlwaysRunning
    Set-ItemProperty $poolPath -Name processModel.idleTimeout -Value ([TimeSpan]::Zero)

    $conflict = Get-WebBinding -Port $Port -ErrorAction SilentlyContinue | Where-Object { $_.ItemXPath -notmatch "@name='$([regex]::Escape($SiteName))'" }
    if ($conflict) { Stop-Install "Le port $Port est déjà utilisé par un autre site IIS. Relancez avec -Port <autre port>." }

    if (-not (Test-Path $sitePath)) {
        New-Website -Name $SiteName -PhysicalPath $InstallDir -ApplicationPool $SiteName -Port $Port | Out-Null
    }
    else {
        Set-ItemProperty $sitePath -Name physicalPath -Value $InstallDir
        Set-ItemProperty $sitePath -Name applicationPool -Value $SiteName
        Set-ItemProperty $sitePath -Name bindings -Value @{ protocol = 'http'; bindingInformation = "*:${Port}:" }
    }
    Set-WebConfigurationProperty -PSPath IIS:\ -Location $SiteName -Filter system.webServer/security/authentication/anonymousAuthentication -Name userName -Value ''
    Write-Ok "Pool et site IIS « $SiteName » prêts (port $Port)."
}

Set-InstallAcl

if ($Update) {
    Write-Ok 'Pare-feu inchangé.'
}
else {
    $ruleName = "$SiteName (reverse proxy uniquement)"
    Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($proxies.Count -gt 0) {
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $Port -RemoteAddress $proxies -Action Allow | Out-Null
        Write-Ok "Pare-feu : port $Port ouvert à $($proxies -join ', ') uniquement."
    }
    else {
        Write-Info "Pare-feu : aucune règle créée, le site n'est joignable que depuis ce serveur (http://localhost:$Port)."
    }
}

# ---------------------------------------------------------------------------------------------
Write-Title '6/6  Démarrage et vérification'

$startedAt = Get-Date
Start-SitePool
$healthy = Test-SiteHealth

$log = Get-ChildItem (Join-Path $InstallDir 'logs\intranetad-*.log') -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
$recent = @()
if ($log) {
    $recent = Get-Content $log.FullName -Encoding UTF8 -Tail 200 | Where-Object {
        $t = [datetime]::MinValue
        ($_.Length -ge 19) -and
        [datetime]::TryParseExact($_.Substring(0, 19), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$t) -and
        $t -ge $startedAt.AddSeconds(-5)
    }
}

if ($healthy) { Write-Ok "Le site répond : http://localhost:$Port" }
else {
    Write-Warn2 'Le site ne répond pas.'
    Write-Info 'Erreurs récentes du module ASP.NET Core (Observateur d''événements) :'
    Get-WinEvent -LogName Application -MaxEvents 30 -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -like 'IIS AspNetCore Module*' -and $_.TimeCreated -ge $startedAt } |
        Select-Object -First 3 | ForEach-Object { Write-Info ($_.Message -split "`n" | Select-Object -First 6 | Out-String) }
}
if ($recent | Select-String -SimpleMatch 'Connexion LDAPS OK') { Write-Ok 'Connexion à l''AD réussie avec le compte de service.' }
elseif ($recent | Select-String -SimpleMatch 'Connexion LDAPS impossible') { Write-Warn2 'L''application ne parvient pas à joindre l''AD : voir le log.' }
if ($recent | Select-String -SimpleMatch 'WGDashboard joignable') { Write-Ok 'WGDashboard joignable.' }
$errors = @($recent | Where-Object { $_ -match '\[(ERR|FTL)\]' })
if ($errors.Count -gt 0) {
    Write-Warn2 "$($errors.Count) erreur(s) dans le log depuis le démarrage :"
    $errors | Select-Object -First 5 | ForEach-Object { Write-Info $_ }
}

# --- Retour arrière si la nouvelle version ne démarre pas ---
if (-not $healthy -and $backup) {
    $restore = $Update -or (Read-YesNo 'Restaurer la version d''avant (fichiers, base et configuration) ?' $true)
    if ($restore) {
        Restore-Install $backup
        Start-SitePool
        if (Test-SiteHealth) { Write-Ok 'Version précédente restaurée : le site répond.' }
        else { Write-Warn2 'Le site ne répond toujours pas après la restauration : voir le log et l''Observateur d''événements.' }
        Write-Title 'Mise à jour annulée'
        Write-Info 'La nouvelle version ne démarrait pas : les erreurs ci-dessus en donnent la cause.'
        Write-Info 'Si elle exige un nouveau réglage, relancez le script sans -Update pour le renseigner.'
        exit 1
    }
}

Write-Title 'Terminé'
Write-Info "Portail       : http://localhost:$Port (depuis ce serveur)"
Write-Info "Configuration : $localJsonPath (relancez ce script pour la modifier)"
Write-Info "Logs          : $(Join-Path $InstallDir 'logs')"
if ($backup) { Write-Info "Sauvegarde    : $backup ($KeepBackups dernières conservées dans $BackupDir)" }
if (-not $healthy) { Write-Warn2 'Le site ne répond pas : corrigez la cause indiquée plus haut, puis relancez le script.' }
if (-not $Update) {
    Write-Host ''
    Write-Info 'Étapes suivantes :'
    Write-Info "  1. Connectez-vous avec un compte membre de « $(($adminGroupDn -split ',')[0] -replace '^(?i)CN=', '') » (reconnexion nécessaire après un ajout au groupe)."
    if ($proxies.Count -gt 0) { Write-Info "  2. Sur le reverse proxy, publiez https://<votre domaine> vers http://<IP de ce serveur>:$Port avec X-Forwarded-For et X-Forwarded-Proto." }
    else { Write-Info '  2. Pour un accès depuis le réseau, relancez ce script avec l''IP de votre reverse proxy.' }
    Write-Info '  3. Pour tester depuis un autre poste sans HTTPS : Administration → Paramètres → Connexion en HTTP (tests).'
    Write-Info "  4. Mises à jour suivantes : powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1 -Update"
}
