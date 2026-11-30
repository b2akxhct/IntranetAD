# Installer IntranetAD sous IIS

Ce guide vaut pour n'importe quel domaine Active Directory. Deux méthodes :

- **avec le script `deploy/Install-IntranetAD.ps1`** (recommandé) : il installe les prérequis, pose les questions (compte de service, OU, groupe d'administration, options) et configure tout ;
- **à la main** (section 4), pour comprendre ou adapter chaque étape.

Dans les exemples, remplacez `exemple.local`, `DC=exemple,DC=local`, `dc01` et les adresses IP par les vôtres.

---

## 1. Prérequis

| Élément | Détail |
|---|---|
| Serveur | Windows Server 2019 ou plus récent (Windows 10/11 possible pour un test), **membre du domaine** ou contrôleur de domaine |
| IIS | Installé par le script si absent |
| Hosting Bundle ASP.NET Core 10 | Installé par le script si absent (téléchargé chez Microsoft, empreinte SHA-512 vérifiée) |
| LDAPS | Actif sur au moins un contrôleur de domaine (port 636, certificat installé) |
| Compte de service | Compte AD dédié au portail (section 2.1) |
| Reverse proxy HTTPS | Nginx Proxy Manager, nginx, Traefik, Caddy, HAProxy… Il publie le portail en HTTPS ; IIS reste en HTTP sur le réseau interne |
| Optionnel | WGDashboard ≥ 4.3 (VPN WireGuard), Proxmox VE avec un royaume Active Directory, clés hCaptcha, panel Pterodactyl |

### Obtenir l'archive

Sur une machine avec le SDK .NET 10 :

```bash
dotnet publish -c Release -r win-x64 --self-contained false -o publish
cd publish && zip -r ../IntranetAD.zip . && cd ..
```

Copiez ensuite sur le serveur, dans un même dossier (ex. `C:\Temp\IntranetAD\`) :
- `IntranetAD.zip` ;
- `deploy/Install-IntranetAD.ps1`.

---

## 2. Préparer l'Active Directory

### 2.1 Compte de service

Le portail lit et modifie l'annuaire avec ce compte. Il ne peut **pas** servir à se connecter au portail (refus volontaire).

```powershell
New-ADUser -Name "svc-intranet" -SamAccountName "svc-intranet" -Path "OU=Comptes de service,DC=exemple,DC=local" `
    -AccountPassword (Read-Host "Mot de passe" -AsSecureString) -Enabled $true -PasswordNeverExpires $true `
    -Description "Compte de service IntranetAD"
```

- Ne le mettez dans **aucun groupe à privilèges** (Admins du domaine, etc.) : la délégation de la section 2.3 suffit.
- Mot de passe long et aléatoire. Il sera stocké dans `appsettings.Local.json`, lisible seulement par le pool IIS et les administrateurs du serveur.

### 2.2 OU gérée et groupe d'administration

- **OU gérée** (ex. `OU=Intranet,DC=exemple,DC=local`) : le portail n'administre que ce qu'elle contient (comptes, groupes, sous-OU). Les comptes situés ailleurs peuvent se connecter, mais pas être modifiés.
- **Groupe d'administration** (ex. `Intranet-Admins`) : ses membres, y compris imbriqués, ont tous les droits sur le portail. D'autres rôles plus restreints existent (section 7.9).

Le script propose de **créer les deux** s'ils n'existent pas, et d'ajouter votre compte au groupe.

### 2.3 Délégation des droits

Le script propose de l'appliquer automatiquement : il faut un compte Admin du domaine. Commandes équivalentes :

```powershell
$ou = "OU=Intranet,DC=exemple,DC=local"
$sa = "EXEMPLE\svc-intranet"     # NetBIOS\compte

dsacls $ou /I:T /G "${sa}:CCDC;user" "${sa}:CCDC;group" "${sa}:CCDC;organizationalUnit"
dsacls $ou /I:S /G "${sa}:RPWP;;user" "${sa}:CA;Reset Password;user"
dsacls $ou /I:S /G "${sa}:RPWP;;group"
dsacls $ou /I:S /G "${sa}:RPWP;;organizationalUnit" "${sa}:RCWD;;organizationalUnit"
```

Pour gérer les membres d'un groupe situé **hors** de l'OU (ex. un groupe d'accès à un service) :

```powershell
dsacls "CN=Mon-Groupe,CN=Users,DC=exemple,DC=local" /G "${sa}:RPWP;member"
```

**Ordinateurs** (page *Machines*) : droits **ciblés** sur l'OU gérée et sur chaque conteneur d'ordinateurs déclaré (ex. `CN=Computers`) :

```powershell
foreach ($cible in "OU=Intranet,DC=exemple,DC=local", "CN=Computers,DC=exemple,DC=local") {
    dsacls $cible /I:T /G "${sa}:CCDC;computer"          # créer / supprimer : nécessaire au déplacement
    dsacls $cible /I:S /G "${sa}:RPWP;managedBy;computer" # attribut « Géré par » uniquement
}
```

> Ne donnez **pas** « toutes les propriétés » (`RPWP;;computer`) sur les ordinateurs : pouvoir écrire n'importe quel attribut d'un ordinateur (ex. la délégation Kerberos) permet d'en prendre le contrôle.

### 2.4 LDAPS et certificat

Le script inspecte le certificat et choisit seul. Pour le voir à la main (compatible Windows PowerShell 5.1) :

```powershell
$server = "dc01.exemple.local"
$tcp  = [Net.Sockets.TcpClient]::new($server, 636)
$ssl  = [Net.Security.SslStream]::new($tcp.GetStream(), $false, { $true })
$ssl.AuthenticateAsClient($server)
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
$sha  = [Security.Cryptography.SHA256]::Create()
"Empreinte SHA-256 : " + (-join ($sha.ComputeHash($cert.RawData) | ForEach-Object { $_.ToString("X2") }))
"Sujet / Émetteur  : " + $cert.Subject + "  /  " + $cert.Issuer
"Expire le         : " + $cert.NotAfter
$ssl.Dispose(); $tcp.Dispose()
```

| Certificat | Configuration |
|---|---|
| Émis par une autorité approuvée par le serveur (ex. AD CS), au nom du DC | `Ldap:Server` = nom complet du DC, pas d'empreinte. Les renouvellements sont transparents |
| Auto-signé, ou serveur joint par son IP | Empreinte épinglée dans `Ldap:CertificateThumbprint`. **À mettre à jour à chaque renouvellement** : relancez le script |

---

## 3. Installation avec le script (recommandé)

### 3.1 Lancer

PowerShell **en administrateur**, dans le dossier où se trouvent l'archive et le script :

```powershell
Unblock-File .\Install-IntranetAD.ps1
powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1
```

Facultatif, vérifier d'abord la syntaxe du script, sans rien exécuter :

```powershell
$e = $null; [void][Management.Automation.Language.Parser]::ParseFile((Resolve-Path .\Install-IntranetAD.ps1), [ref]$null, [ref]$e); if ($e) { $e } else { "Syntaxe OK" }
```

| Paramètre | Défaut | Rôle |
|---|---|---|
| `-ZipPath` | `IntranetAD.zip` à côté du script | Archive de l'application |
| `-InstallDir` | `C:\Services\IntranetAD` | Dossier d'installation |
| `-SiteName` | `IntranetAD` | Nom du site et du pool IIS |
| `-Port` | `8081`, ou le port du site existant | Port HTTP du site (le reverse proxy s'y connecte) |
| `-SkipPrerequisites` | — | Ne pas vérifier ni installer IIS et le Hosting Bundle |
| `-Update` | — | Mise à jour sans aucune question (section 8) |
| `-BackupDir` | `C:\Services\IntranetAD-sauvegardes` | Dossier des sauvegardes faites avant chaque mise à jour |
| `-KeepBackups` | `3` | Nombre de sauvegardes conservées |

### 3.2 Ce qu'il demande

Les valeurs entre crochets sont proposées par défaut ; **Entrée** les accepte. Les secrets sont saisis masqués.

| Question | Remarque |
|---|---|
| DN racine du domaine | Détecté automatiquement si le module ActiveDirectory est présent |
| Contrôleur de domaine LDAPS | Le certificat est inspecté ; le script propose le bon nom si besoin |
| Compte de service + mot de passe | **Le mot de passe est vérifié auprès de l'AD** avant d'être enregistré |
| OU gérée | Créée si elle n'existe pas (après confirmation) |
| Groupe d'administration | Créé si besoin, avec ajout d'un compte |
| Délégation | Proposée à la première installation |
| Conteneurs d'ordinateurs gérables | En plus de l'OU gérée ; `CN=Computers` proposé. Droits ciblés sur les ordinateurs proposés ensuite |
| Nom du portail, fuseau horaire | |
| IP du ou des reverse proxies | Seules autorisées par le pare-feu ; vide = accès depuis le serveur seulement |
| hCaptcha | Facultatif |
| VPN WGDashboard : adresse, clé API | Facultatif ; **la connexion est testée** et les interfaces listées |
| Proxmox VE : adresse, empreinte du certificat, jeton, royaume | Facultatif ; **empreinte comparée** à celle du serveur, **jeton testé**, royaume vérifié |
| Pterodactyl : adresse, clé API | Facultatif |

### 3.3 Ce qu'il fait

1. Installe IIS et le Hosting Bundle si besoin.
2. Arrête le pool, extrait l'archive. La base `App_Data`, les logs et `appsettings.Local.json` ne sont jamais écrasés.
3. Écrit `appsettings.Local.json` (UTF-8). Il n'y a **aucun fichier JSON à éditer à la main**.
4. Crée ou met à jour le pool (« Aucun code managé », toujours démarré) et le site IIS.
5. Applique les droits NTFS : application en lecture seule pour le pool, `App_Data` et `logs` en écriture, secrets lisibles par le pool et les administrateurs seulement.
6. Crée la règle de pare-feu pour les reverse proxies.
7. Démarre le site, vérifie `/health`, et lit le log : connexion à l'AD, WGDashboard, erreurs.

### 3.4 Relancer

Le script se relance à volonté, pour un **changement de configuration** ou une **mise à jour** : les valeurs actuelles sont proposées, et Entrée les conserve. Au premier passage sur une ancienne installation, il reprend aussi les valeurs que les versions précédentes mettaient dans `appsettings.json`.

Sur une installation existante, il fait toujours, avant de toucher aux fichiers :
1. une **sauvegarde** complète (application, base, `appsettings.Local.json`, clés) dans `C:\Services\IntranetAD-sauvegardes\<date>`, accessible aux administrateurs seulement. Les 3 plus récentes sont conservées ;
2. le **retrait des fichiers de l'ancienne version**. Seuls `App_Data`, `logs` et `appsettings.Local.json` restent ;
3. si la nouvelle version ne démarre pas, la **restauration** de la sauvegarde. Elle est proposée en mode interactif, et automatique avec `-Update`.

---

## 4. Installation manuelle (alternative)

### 4.1 IIS et Hosting Bundle

```powershell
Install-WindowsFeature Web-Server, Web-Mgmt-Console
```

Téléchargez le **Hosting Bundle** (section *ASP.NET Core Runtime 10.0.x*) sur https://dotnet.microsoft.com/download/dotnet/10.0, installez-le, puis :

```powershell
net stop was /y; net start w3svc
Get-WebGlobalModule | Where-Object Name -like "AspNetCoreModule*"   # doit lister AspNetCoreModuleV2
```

### 4.2 Fichiers

```powershell
$app = "C:\Services\IntranetAD"
New-Item -ItemType Directory -Force $app, "$app\App_Data", "$app\logs" | Out-Null
Expand-Archive -Path .\IntranetAD.zip -DestinationPath $app -Force
```

### 4.3 Configuration

Créez `C:\Services\IntranetAD\appsettings.Local.json` **dans le Bloc-notes** (pas dans PowerShell), encodage **UTF-8**. Supprimez les sections des options inutilisées :

```json
{
  "Portal": { "Title": "Intranet", "TimeZone": "Romance Standard Time" },
  "Ldap": {
    "Server": "dc01.exemple.local",
    "CertificateThumbprint": "",
    "BindDn": "CN=svc-intranet,OU=Comptes de service,DC=exemple,DC=local",
    "BindPassword": "<mot de passe>",
    "RootDn": "DC=exemple,DC=local",
    "ManagedBaseDn": "OU=Intranet,DC=exemple,DC=local",
    "DefaultUpnSuffix": "exemple.local"
  },
  "Access": { "AdminGroups": [ "CN=Intranet-Admins,OU=Intranet,DC=exemple,DC=local" ] },
  "Security": { "KnownProxies": [ "192.0.2.10" ] },
  "HCaptcha": { "SiteKey": "", "Secret": "" },
  "WireGuard": { "BaseUrl": "", "ApiKey": "", "DefaultConfiguration": "" },
  "Proxmox": { "BaseUrl": "", "TokenId": "", "TokenSecret": "", "Realm": "ad", "CertificateThumbprint": "" },
  "Pterodactyl": { "BaseUrl": "", "ApplicationApiKey": "" }
}
```

- Dans un mot de passe, `\` s'écrit `\\` et `"` s'écrit `\"`.
- Vérifier la syntaxe : `Get-Content "$app\appsettings.Local.json" -Raw | ConvertFrom-Json | Out-Null; "JSON valide"`.
- Tous les réglages et leurs valeurs par défaut sont dans `appsettings.json`. **Ne modifiez pas ce fichier** : il est remplacé à chaque mise à jour. Toute surcharge va dans `appsettings.Local.json`.

### 4.4 Pool, site, droits, pare-feu

```powershell
Import-Module WebAdministration
$site = "IntranetAD"; $port = 8081; $pool = "IIS AppPool\$site"

if (-not (Test-Path IIS:\AppPools\$site)) { New-WebAppPool -Name $site | Out-Null }
Set-ItemProperty IIS:\AppPools\$site -Name managedRuntimeVersion -Value ""
Set-ItemProperty IIS:\AppPools\$site -Name startMode -Value AlwaysRunning
Set-ItemProperty IIS:\AppPools\$site -Name processModel.idleTimeout -Value ([TimeSpan]::Zero)
if (-not (Test-Path IIS:\Sites\$site)) { New-Website -Name $site -PhysicalPath $app -ApplicationPool $site -Port $port | Out-Null }
Set-WebConfigurationProperty -PSPath IIS:\ -Location $site -Filter system.webServer/security/authentication/anonymousAuthentication -Name userName -Value ""

# SID : *S-1-5-32-544 = Administrateurs, *S-1-5-18 = Système (toutes langues de Windows)
icacls $app /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "${pool}:(OI)(CI)RX"
icacls "$app\App_Data" /grant "${pool}:(OI)(CI)M"
icacls "$app\logs"     /grant "${pool}:(OI)(CI)M"
icacls "$app\appsettings.Local.json" /inheritance:r /grant:r "*S-1-5-32-544:F" "${pool}:R"

if (-not (Get-NetFirewallRule -DisplayName "$site (reverse proxy uniquement)" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "$site (reverse proxy uniquement)" -Direction Inbound `
        -Protocol TCP -LocalPort $port -RemoteAddress 192.0.2.10 -Action Allow | Out-Null
}
```

> Le site pointe sur le dossier de l'application, **pas** sur `wwwroot`. Toutes les requêtes passent par l'application, qui ne sert que `wwwroot` : `appsettings*.json` et `App_Data` ne sont jamais téléchargeables.

### 4.5 Démarrer et vérifier

```powershell
Start-WebAppPool $site
Invoke-WebRequest "http://localhost:$port/health" -UseBasicParsing | Select-Object StatusCode, Content   # 200 / ok
Get-Content (Get-ChildItem "$app\logs\intranetad-*.log" | Sort-Object LastWriteTime | Select-Object -Last 1) -Tail 20 -Encoding UTF8
```

Le log doit contenir `Connexion LDAPS OK`.

---

## 5. Reverse proxy

Publiez `https://intranet.exemple.fr` vers `http://<IP du serveur IIS>:8081`, en transmettant :

```nginx
location / {
    proxy_pass         http://<IP du serveur IIS>:8081;
    proxy_set_header   Host              $host;
    proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header   X-Forwarded-Proto $scheme;
}
```

- Nginx Proxy Manager, Traefik et Caddy envoient ces en-têtes par défaut.
- L'IP du proxy doit figurer dans `Security:KnownProxies` (question du script) : sinon le portail ignore ces en-têtes, l'audit montre l'IP du proxy au lieu de celle du visiteur, et la connexion HTTPS d'origine n'est pas reconnue.

---

## 6. Vérifier

**Sans HTTPS**, le navigateur n'accepte le cookie de session qu'en `http://localhost`. Pour tester :
- **Depuis le serveur** : `http://localhost:8081`.
- **Par le reverse proxy en HTTPS** : le plus fidèle.
- **Depuis un autre poste en HTTP** : *Administration → Paramètres → Connexion en HTTP (tests)*, pour 1 à 72 h. L'autorisation expire seule, et un bandeau « Mode test » s'affiche tant qu'elle est active. Il faut aussi ouvrir le port au poste dans le pare-feu, comme rappelé sur la page.

| Test | Attendu |
|---|---|
| Connexion d'un compte (`jean`, `jean@exemple.local` ou `EXEMPLE\jean`) | « Mon profil » s'affiche, groupe principal compris |
| Connexion avec le compte de service | Refusée (volontaire) |
| Modifier son profil, changer son mot de passe | OK, visible dans l'AD |
| Compte membre du groupe d'administration | Menus Administration visibles (après reconnexion) |
| Créer un compte avec « changement à la première connexion » | À sa connexion, page « Nouveau mot de passe » |
| Désactiver, réactiver, déverrouiller, réinitialiser | OK |
| Fiche d'un groupe (ex. Utilisateurs du domaine) | Membres listés, y compris « via groupe principal » |
| Fiche d'un compte Admins du domaine | Message « Compte protégé… », aucune action possible |
| OU : créer, protéger, déplacer, supprimer | OK, protection visible dans la console AD |
| Désactiver un compte connecté | Session fermée dans les 5 minutes |
| VPN (si activé) : créer un accès, le télécharger depuis « Mon VPN » | Peer dans WGDashboard, `.conf` et QR code |
| *Administration → Tableau de bord* | Indicateurs des comptes, état des services ; un compte verrouillé s'y déverrouille |
| *Administration → Journal* : filtrer, exporter | Les actions des tests ci-dessus ; le CSV s'ouvre dans Excel |
| « Mes outils » | Pastille « En ligne » / « Hors ligne » sur les outils surveillés (au bout d'une minute) |
| *Machines* : attribuer un ordinateur à un compte | « Géré par » rempli dans la console AD ; « Mes machines » apparaît pour ce compte (sous 5 min) |
| *Machines* : déplacer un ordinateur de `CN=Computers` vers l'OU gérée | Déplacé ; les GPO de l'OU s'appliquent au prochain démarrage |
| *Machines* : fiche d'un contrôleur de domaine | Lecture seule |
| WAPT (si configuré) : *Tester* dans Paramètres, puis connexion dans l'onglet *WAPT* | Postes listés ; détail d'un poste avec ses paquets ; état WAPT sur la fiche *Machines* |
| WAPT : se déconnecter du portail, puis revenir | Il faut se reconnecter à WAPT |
| Proxmox (si activé) : *Simuler* puis *Synchroniser* | Journal de la tâche affiché ; comptes du royaume avec leur état AD |
| Proxmox : désactiver dans le portail un compte présent dans Proxmox | Message « Compte Proxmox désactivé » ; réactivé avec le compte AD |
| Log | Une ligne `AUDIT` par action, aucun mot de passe |

---

## 7. Options

### 7.1 hCaptcha

Clés sur https://dashboard.hcaptcha.com, puis ajoutez le domaine public du portail dans la liste des domaines du site. Sans clés, seule la limitation de tentatives protège la connexion (avertissement au démarrage).

### 7.2 VPN WireGuard (WGDashboard)

- Clé API : WGDashboard → *Settings* → tout en bas → **API Key**, créer une clé.
- **N'ouvrez le port de WGDashboard (10086 par défaut) qu'au serveur IntranetAD** : la clé donne le contrôle total du VPN.
- WGDashboard écrit la clé API en clair dans son journal : restreignez l'accès à ses logs.
- Fonctionnement détaillé : README, section « VPN WireGuard ».

### 7.3 Proxmox VE (facultatif)

Ce que fait le portail (page *Administration → Proxmox*, réservée aux admins du portail) :
- état des nœuds, des VM et des conteneurs, en lecture seule, avec un résumé sur le tableau de bord ;
- **synchronisation du royaume AD**, à la demande (bouton *Simuler* sans rien écrire, puis *Synchroniser*) ou toutes les N heures (`Proxmox:RealmSyncHours`) ;
- **comptes alignés sur l'AD** : un compte AD désactivé, expiré ou supprimé est désactivé dans Proxmox, tout de suite quand l'action vient du portail, sinon au contrôle suivant (toutes les 10 min). Il est réactivé quand le compte AD redevient actif. Un compte désactivé **à la main** dans Proxmox n'est jamais réactivé par le portail. Si l'AD ne répond pas, ou si la plupart des comptes y sont introuvables (mauvais royaume…), rien n'est modifié.

**Prérequis : un royaume de type *Active Directory*** dans Proxmox (*Datacenter → Permissions → Realms*, ex. `ad`). Le portail retrouve le compte AD d'après le nom du compte Proxmox : `jean@ad` ↔ `jean` (sAMAccountName). Après la première synchronisation, vérifiez sur la page Proxmox que la colonne *AD* n'affiche pas « Introuvable » ; sinon, réglez l'attribut utilisateur du royaume sur `sAMAccountName`.

**Créer le jeton d'API** (shell d'un nœud Proxmox) : un utilisateur dédié, un rôle limité à ce dont le portail a besoin, puis le jeton :

```bash
pveum role add IntranetAD -privs "Sys.Audit VM.Audit User.Modify Realm.AllocateUser"
pveum user add intranet@pve -comment "Portail IntranetAD"
pveum acl modify /access -user intranet@pve -role IntranetAD
pveum acl modify /nodes -user intranet@pve -role IntranetAD
pveum acl modify /vms -user intranet@pve -role IntranetAD
pveum user token add intranet@pve portail -privsep 0
```

| Privilège | Sert à |
|---|---|
| `Sys.Audit` | Lire l'état des nœuds et les tâches |
| `VM.Audit` | Lister les VM et conteneurs |
| `User.Modify` | Lister, désactiver, réactiver les comptes ; synchroniser le royaume |
| `Realm.AllocateUser` | Synchroniser le royaume |

- La dernière commande affiche le secret **une seule fois** : le script le demande. Identifiant du jeton : `intranet@pve!portail`.
- `-privsep 0` : le jeton a exactement les droits de l'utilisateur `intranet@pve`, qui n'a que ce rôle.
- Le certificat de Proxmox est émis par l'autorité interne du cluster, inconnue de Windows : le portail l'épingle par son **empreinte SHA-256**. Le script la demande ; relevez-la dans le shell d'un nœud :

  ```bash
  f=/etc/pve/local/pveproxy-ssl.pem; [ -f $f ] || f=/etc/pve/local/pve-ssl.pem; openssl x509 -in $f -noout -fingerprint -sha256
  ```

  La ligne entière peut être collée (`sha256 Fingerprint=8E:F9:…`). Le script la compare à l'empreinte présentée par le serveur et signale toute différence. Laissez-la vide seulement si le certificat est reconnu par Windows (ex. Let's Encrypt). Relancez le script quand le certificat est renouvelé.

Réglages (dans `appsettings.Local.json`, valeurs par défaut dans `appsettings.json`) :

| Réglage | Défaut | Rôle |
|---|---|---|
| `Proxmox:DisableWithAd` | `true` | Aligner les comptes Proxmox sur l'AD |
| `Proxmox:SyncMinutes` | `10` | Fréquence du contrôle |
| `Proxmox:RealmSyncHours` | `0` | Synchronisation automatique du royaume (0 = à la demande) |
| `Proxmox:RealmSyncScope` | `both` | `users`, `groups` ou `both` |
| `Proxmox:RealmSyncRemoveVanished` | vide | Vide = réglage du royaume. `entry` supprime de Proxmox les comptes disparus de l'AD, `acl;properties;entry` aussi leurs droits et propriétés |

### 7.4 Machines

- **Page *Administration → Machines*** (admins du portail, des comptes et du domaine) :
  - les ordinateurs du domaine, avec leur emplacement (OU), leur système, leur dernière connexion et le compte à qui ils sont attribués ;
  - des filtres par emplacement et par état (attribuées, non attribuées, inactives, désactivées).
- **Attribution** : elle écrit l'attribut standard **« Géré par »** (`managedBy`) de l'ordinateur, visible dans la console AD. Un seul compte par machine. Quand un compte est supprimé, l'AD retire de lui-même l'attribution.
- **« Mes machines »** : la page apparaît pour un utilisateur qui a au moins une machine attribuée. Elle figure aussi sur la fiche de son compte.
- **Déplacement** : entre l'OU gérée et les conteneurs déclarés (`Ldap:ComputerContainers`, ex. `CN=Computers`). Les GPO de la destination s'appliquent au prochain démarrage de la machine : par exemple, l'installation d'un agent de déploiement liée à une OU.
- **Jamais modifiables** : les contrôleurs de domaine, les objets système, et les ordinateurs hors du périmètre (affichés en lecture seule).
- Droits nécessaires : section 2.3, partie « Ordinateurs ».

| Réglage | Défaut | Rôle |
|---|---|---|
| `Ldap:ComputerSearchBaseDn` | racine du domaine | Où chercher les ordinateurs affichés |
| `Ldap:ComputerContainers` | aucun | Conteneurs gérables en plus de l'OU gérée |

### 7.5 WAPT (facultatif, lecture seule)

Consultation des postes gérés par un serveur **WAPT 2.7** : état des paquets (OK, en erreur, à mettre à jour), dernier contact, utilisateurs, OU vue par WAPT, paquets installés de chaque poste. L'état WAPT apparaît aussi sur la fiche *Machines*. **Aucun déploiement** depuis le portail : ils se font dans la console WAPT.

1. *Administration → Paramètres → WAPT* :
   - l'adresse du serveur (`https://wapt.exemple.local`) ;
   - l'empreinte SHA-256 de son certificat, auto-signé par défaut sur WAPT. Relevez-la **sur le serveur WAPT lui-même** :
     ```bash
     openssl s_client -connect 127.0.0.1:443 -servername <nom du serveur> </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
     ```
   - puis **Tester**.
2. *Administration → WAPT* (admins du portail) : chaque admin se connecte avec **son compte WAPT**.
   - Le mot de passe sert uniquement à ouvrir la session : il n'est **jamais enregistré**.
   - Le portail génère une clé en mémoire et fait signer un certificat client temporaire par WAPT, exigé par son API depuis la version 2.5.
   - La session dure 30 minutes, prolongées à chaque consultation, ou **4 heures** avec la case prévue.
   - Elle est effacée à la déconnexion de WAPT ou du portail, et au redémarrage du site.
3. **Préférez un compte WAPT limité à la consultation** (droit `view`) au compte `admin`, qui peut déployer sur toutes les machines.

À savoir :
- Sous Windows, la clé temporaire passe par le magasin de clés de Windows le temps de la session : c'est une limitation de SChannel pour les certificats clients. Elle est supprimée à la fin de la session.
- Chaque connexion à WAPT, réussie ou non, est tracée dans le journal, avec le mode 30 min ou 4 h. Jamais le mot de passe.
- Après 10 échecs de connexion, le portail bloque de nouvelles tentatives pendant 20 minutes (mêmes réglages que la connexion au portail).

### 7.6 Tableau de bord, journal et état des services

- **Tableau de bord** (*Administration → Tableau de bord*, tous les rôles d'administration ; chacun voit ses sections) :
  - comptes verrouillés, mots de passe expirés ou qui expirent, changement imposé, comptes expirés ou qui expirent, comptes inactifs ;
  - VPN, Proxmox, état des services, connexions refusées et activité récente.
- **Journal d'audit** (*Administration → Journal*, admins du portail) : toutes les actions, filtrables par période, auteur, action, cible et résultat, avec un export CSV. Il est conservé `Portal:AuditRetentionDays` jours (365 par défaut). Les lignes `AUDIT` des logs restent écrites en parallèle.
- **État des services** : chaque outil du catalogue est testé depuis le serveur toutes les minutes, ainsi que l'AD, WGDashboard et Proxmox.
  - Un outil qui répond, même par une page de connexion, est « En ligne ». Il est « Erreur » sur un code 5xx, et « Hors ligne » sans réponse.
  - L'option *Surveiller* et une *URL testée* (ex. adresse interne) se règlent par outil dans le catalogue.
  - Aucun identifiant n'est envoyé. Un certificat invalide est signalé, mais ne bloque pas le test.

| Réglage | Défaut |
|---|---|
| `Dashboard:PasswordExpiryWarningDays` | `14` |
| `Dashboard:AccountExpiryWarningDays` | `30` |
| `Dashboard:InactiveDays` | `90` (dernière connexion connue à environ 14 jours près : attribut `lastLogonTimestamp`) |
| `Monitoring:IntervalSeconds` / `TimeoutSeconds` | `60` / `5` |

### 7.7 Pterodactyl (facultatif)

Synchronisation des comptes du panel avec l'AD : un utilisateur crée ou met à jour son compte depuis « Mes outils ».
- Clé : panel → *Admin* → *Application API* → droit *Users : Read & Write*.
- Désactivé tant que `Pterodactyl:BaseUrl` est vide : répondez **non** à la question du script.

### 7.8 Paramètres modifiables à chaud

*Administration → Paramètres* (admins du portail) : autorisation temporaire de la connexion en HTTP pour les tests. Chaque changement est tracé dans l'audit.

### 7.9 Rôles

| Réglage | Droits |
|---|---|
| `Access:AdminGroups` | Tout, dont catalogue d'outils, paramètres, journal, Proxmox et WAPT |
| `Access:UserAdminGroups` | Comptes, machines (et VPN) |
| `Access:DomainAdminGroups` | Groupes, OU et machines |
| `Access:VpnAdminGroups` | VPN |

À ajouter dans `appsettings.Local.json` sous forme de DN complets, puis recycler le pool.

---

## 8. Mettre à jour

**Avec le script, sans question** (recommandé) : copiez la nouvelle archive et le script de la nouvelle version (dossier `deploy\` de l'archive) dans un même dossier, puis :

```powershell
powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1 -Update
```

- La configuration existante est réutilisée telle quelle. Le pool, le site et le pare-feu ne sont pas modifiés.
- Sauvegarde, retrait des anciens fichiers, démarrage, vérification de `/health`, et restauration automatique en cas d'échec (section 3.4).
- `-Update` refuse de démarrer, sans rien modifier, si `appsettings.Local.json` est incomplet (installation faite avec une ancienne version du guide, par exemple). Lancez alors le script une fois sans `-Update` : il reprend les valeurs actuelles et complète le fichier.
- Si la nouvelle version exige un nouveau réglage, elle ne démarre pas et l'ancienne est restaurée. Relancez alors sans `-Update` pour le renseigner.

**Avec le script, en interactif** : sans `-Update`, pour changer aussi la configuration (Entrée = conserver).

**Revenir à une sauvegarde à la main** :

```powershell
Stop-WebAppPool IntranetAD
robocopy C:\Services\IntranetAD-sauvegardes\<date> C:\Services\IntranetAD /E
Start-WebAppPool IntranetAD
```

**Sans le script** :

```powershell
Stop-WebAppPool IntranetAD
Expand-Archive -Path .\IntranetAD.zip -DestinationPath C:\Services\IntranetAD -Force
Start-WebAppPool IntranetAD
```

Ne supprimez jamais `App_Data\keys` : ce sont les clés de chiffrement des cookies. Sans elles, toutes les sessions sont fermées.

---

## 9. Sauvegarder

À sauvegarder régulièrement (le reste se réinstalle depuis l'archive) :

- `appsettings.Local.json` : configuration et secrets ;
- `App_Data\intranet.sqlite` : catalogue d'outils, rattachements VPN, journal d'audit, comptes Proxmox désactivés par le portail, paramètres ;
- `App_Data\keys\` : clés des cookies, chiffrées par DPAPI pour **ce** serveur.

---

## 10. Remplacer une application existante

1. Installez IntranetAD **en parallèle**, sur un autre port, sans toucher à l'ancienne application.
2. Testez (section 6) en `http://localhost`, ou avec l'autorisation HTTP temporaire.
3. Basculez le reverse proxy vers IntranetAD, puis arrêtez l'ancienne application **sans la supprimer**. Pour revenir en arrière, il suffit de rebasculer le proxy.
4. **Changez les secrets que l'ancienne application connaissait**, surtout s'ils étaient stockés en clair : mot de passe du compte de service, clés API. Relancez ensuite le script pour les enregistrer.
5. Quelques jours plus tard, supprimez l'ancienne application.

---

## 11. Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| **HTTP 500.19** | Module ASP.NET Core absent | Installer le Hosting Bundle, puis `iisreset` |
| **HTTP 500.31** | Runtime .NET 10 introuvable | Réinstaller le Hosting Bundle 10.0 ; vérifier `dotnet --list-runtimes` |
| **HTTP 500.30** | L'application plante au démarrage | Lire `logs\intranetad-*.log`. S'il est vide : Observateur d'événements → *Application*, source *IIS AspNetCore Module V2*. Une `OptionsValidationException` cite la clé de configuration manquante : relancez le script |
| Log : `Erreur LDAP 49 … data 52e` | Mot de passe du compte de service faux | Relancer le script : il vérifie le mot de passe avant de l'enregistrer |
| « Connexion LDAPS impossible » | LDAPS inactif, port 636 bloqué, certificat refusé | Section 2.4 ; relancer le script |
| « Certificat LDAPS refusé : empreinte… » | Certificat renouvelé | Relancer le script (nouvelle empreinte) |
| Avertissement « Vous êtes en HTTP » | Accès sans HTTPS depuis un autre poste | Reverse proxy en HTTPS, `http://localhost`, ou autorisation temporaire (section 6) |
| **HTTP 400** « Formulaire expiré » | Formulaire envoyé deux fois ou page trop ancienne | Recharger la page |
| « Droits insuffisants pour le compte de service » | Délégation incomplète | Section 2.3 |
| « Compte protégé par l'AD (adminCount=1) » | Comportement voulu pour les comptes à privilèges | Les gérer dans la console AD |
| L'audit montre l'IP du proxy | `X-Forwarded-For` absent, ou IP du proxy absente de `KnownProxies` | Section 5 ; relancer le script avec la bonne IP |
| Pas de menus d'administration | Compte absent du groupe d'administration, ou pas de reconnexion depuis l'ajout | Vérifier le groupe, se déconnecter et se reconnecter |
| « WGDashboard est injoignable » / « Clé API refusée » | Pare-feu, adresse, ou clé supprimée | Tester l'API depuis le serveur, recréer la clé, relancer le script |
| WAPT : « Connexion TLS à WAPT refusée » | Empreinte absente ou fausse | Relever l'empreinte sur le serveur WAPT (section 7.5) |
| WAPT : « Ce compte WAPT n'a pas le droit de consultation » | Compte sans ACL `view` ni `admin` | Donner le droit `view` au compte dans WAPT |
| « Proxmox est injoignable » | Port 8006 fermé, ou certificat renouvelé (empreinte épinglée) | Relancer le script avec la nouvelle empreinte (section 7.3) |
| Script : « Impossible d'établir une relation de confiance pour le canal sécurisé » | Empreinte vide ou fausse pour un certificat non reconnu par Windows | Saisir l'empreinte relevée sur Proxmox (section 7.3) |
| « Droit refusé par Proxmox : Permission check failed… » | Privilège manquant au rôle ou au jeton | Section 7.3 ; le message cite le chemin et le privilège |
| Proxmox : comptes « Introuvable » dans la colonne AD | Le nom des comptes Proxmox n'est pas le sAMAccountName | Attribut utilisateur du royaume (section 7.3) |
| Un outil reste « Hors ligne » alors qu'il fonctionne | Le serveur IntranetAD ne le joint pas à cette adresse (DNS, pare-feu, proxy) | Renseigner une *URL testée* interne dans le catalogue |
| `icacls` : « Le mappage entre les noms de compte… » | Nom de groupe en anglais sur un Windows en français | Utiliser les SID (section 4.4) |
| Accents illisibles dans les logs (`clÃ©`) | PowerShell 5.1 lit le fichier en ANSI | `Get-Content … -Encoding UTF8` |

Après toute modification de configuration : `Restart-WebAppPool IntranetAD`.
