# IntranetAD

Portail intranet en libre-service pour Active Directory, en **une seule application ASP.NET Core 10** (Razor Pages), hébergée sous IIS.

## Fonctionnalités

| Pour qui | Ce qu'on peut faire |
|---|---|
| Tout utilisateur | Se connecter avec son compte AD, modifier son profil (prénom, nom, email, téléphone, site, adresse), changer son mot de passe (y compris quand l'AD l'impose), voir ses groupes, accéder à ses outils (avec leur **état en ligne / hors ligne**), synchroniser son compte Pterodactyl, **télécharger ses profils VPN** (fichier `.conf` ou QR code) quand un accès lui est accordé, voir **ses machines** attribuées |
| Admin utilisateurs | Rechercher des comptes, les créer, les modifier, les activer ou désactiver, les déverrouiller, réinitialiser leur mot de passe, gérer leur expiration, les renommer, les déplacer, les supprimer, gérer leurs groupes **et leur groupe principal**. Actions en masse possibles |
| Admin utilisateurs ou domaine | **Machines** : ordinateurs du domaine par OU (système, dernière connexion), attribution à un compte (« Géré par » dans l'AD), déplacement entre l'OU gérée et `CN=Computers` (les GPO de la destination s'appliquent). Contrôleurs de domaine jamais modifiables |
| Admin domaine | Créer et supprimer des groupes ; fiche d'un groupe avec **tous** ses membres (y compris ceux qui en font partie par leur groupe principal, comme « Utilisateurs du domaine »), ajout et retrait de membres ; groupes intégrés, système et à privilèges signalés ; créer, renommer, déplacer, décrire, protéger ou supprimer des OU |
| Admin VPN (et admin utilisateurs) | Gérer les accès WireGuard via WGDashboard : créer, activer ou désactiver, supprimer, modifier (IP, DNS, routes, MTU, keepalive), remettre le trafic à zéro, programmer une coupure (date ou volume), rattacher un peer orphelin, allumer ou éteindre une interface. Actions en masse |
| Tout administrateur | **Tableau de bord** : comptes verrouillés (déverrouillage direct), mots de passe expirés ou qui expirent, changement imposé, comptes expirés ou qui expirent, comptes inactifs, VPN, état des services. Chacun ne voit que les sections de son rôle |
| Admin portail | Tout ce qui précède, plus le catalogue d'outils (ajout, édition, ordre, visibilité par groupe, **surveillance de disponibilité**), le **journal d'audit** (filtres, export CSV), **Proxmox VE** (nœuds, VM et conteneurs, synchronisation du royaume AD, comptes Proxmox alignés sur l'AD), **WAPT** (postes, état des paquets, paquets installés, en lecture seule ; chaque admin se connecte avec son compte WAPT, jamais enregistré) et les **paramètres** : autorisation temporaire de la connexion en HTTP pour les tests (1 h à 72 h, expiration automatique, bandeau d'avertissement) |

## Architecture

```
Navigateur ──HTTPS──> Reverse proxy ──HTTP──> IIS / IntranetAD ──LDAPS 636──> AD
                                                    │
                                                    ├── App_Data/intranet.sqlite (outils, VPN, journal d'audit)
                                                    ├── HTTP(S) ──> WGDashboard
                                                    ├── HTTPS ──> Proxmox VE (jeton d'API)
                                                    ├── HTTP(S) ──> outils du catalogue (tests de disponibilité)
                                                    └── HTTPS ──> Pterodactyl, hCaptcha
```

L'interface parle directement à l'annuaire, sans API intermédiaire : chaque action est contrôlée côté serveur, au moment où elle est faite.

```
Options/            configuration typée et validée au démarrage
Infrastructure/
  Ldap/             accès AD : connexion LDAPS, échappement, opérations, protection des OU
  InputRules.cs     validation des saisies
Security/           rôles, session, revalidation, anti-brute-force, hCaptcha, en-têtes, garde-fous admin
Services/           audit, fuseau horaire, profil, catalogue SQLite, client Pterodactyl
  Audit/            journal d'audit en base, purge
  Dashboard/        indicateurs du tableau de bord (cache court)
  Monitoring/       tests de disponibilité des outils et des intégrations
  Proxmox/          client Proxmox VE, synchronisation du royaume, alignement des comptes sur l'AD
  Wapt/             client WAPT 2.7 (certificat client temporaire, sessions en mémoire), réglages
  Vpn/              client WGDashboard, rattachements peer ↔ compte, synchronisation AD → VPN
Pages/              interface (Razor Pages) — gabarit console : barre latérale, en-tête de page, panneaux
Web/                helpers d'affichage (tag helper <icon name="…"/>, avatars, DN, chemins d'OU)
wwwroot/            CSS (thème clair/sombre automatique), JS, icônes SVG, polices IBM Plex (licence OFL,
                    servies localement : la CSP interdit les polices externes) — aucun script ni style inline
```

## Proxmox VE

Écrit d'après la documentation de l'API Proxmox VE (`/api2/json`, jeton `PVEAPIToken`). Client : `Services/Proxmox/ProxmoxClient.cs`. Création du jeton et privilèges : guide, section 7.3.

- **Comptes** : seul le royaume configuré (`Proxmox:Realm`) est concerné. `jean@ad` correspond au compte AD `jean`. Un compte AD désactivé, expiré ou supprimé est désactivé dans Proxmox, puis réactivé quand il revient. Ne sont réactivés que les comptes que le portail avait lui-même désactivés (table `pve_disabled`).
- **Garde-fous** : rien n'est modifié si l'AD ne répond pas, ou si la majorité des comptes du royaume est introuvable dans l'AD (signe d'une erreur de configuration plutôt que de suppressions).
- **Synchronisation du royaume** : c'est la fonction de Proxmox elle-même (`/access/domains/{realm}/sync`). Le portail la lance, attend la fin de la tâche et affiche son journal. La simulation (`dry-run`) n'écrit rien.
- **Lecture seule** pour les nœuds, VM et conteneurs : aucun démarrage ni arrêt depuis le portail.

## VPN WireGuard (WGDashboard)

Écrit d'après l'API de **WGDashboard v4.3.4**. Si une mise à jour de WGDashboard casse quelque chose, c'est dans `Services/Vpn/WgDashboardClient.cs`.

**Fonctionnement :**
- Chaque peer est **rattaché à un compte AD** dans la base du portail (`vpn_peers`). Le nom du peer dans WGDashboard ne fait pas foi.
- **Côté utilisateur**, la page « Mon VPN » n'apparaît que si le compte a au moins un accès. Elle permet seulement de télécharger ses profils **actifs** (`.conf` ou QR code) ; le serveur vérifie que le peer lui appartient.
- **Clés privées** : le portail ne les stocke jamais. Le `.conf` est demandé à WGDashboard au moment du téléchargement, et chaque téléchargement est tracé dans l'audit.
- **Désactiver ou supprimer un compte depuis le portail** désactive ou supprime aussitôt ses peers.
- **Synchronisation** (`WireGuard:SyncMinutes`) pour les changements faits directement dans l'AD :
  - compte désactivé ou expiré : peers désactivés, puis réactivés automatiquement quand le compte revient (seulement ceux que le portail avait coupés) ;
  - compte introuvable : peers désactivés immédiatement, puis supprimés après `DeletionGraceHours` (24 h par défaut). Ce délai protège contre une erreur ou une panne d'annuaire.
  - Si l'AD ou WGDashboard ne répond pas, le passage est abandonné : rien n'est supprimé à l'aveugle.

**Particularités de WGDashboard prises en compte :**
- il ne sait supprimer qu'un peer actif : le portail le réactive une fraction de seconde avant de le supprimer ;
- un peer désactivé ne peut être ni modifié ni téléchargé : il faut d'abord le réactiver ;
- les règles planifiées sont exécutées par WGDashboard, à l'heure du LXC ;
- les liens de partage publics de WGDashboard (`sharePeer`) ne sont volontairement **pas** exposés : ils donnent accès au `.conf` sans authentification.

**Sécurité côté LXC :**
- WGDashboard écrit la **clé API en clair** dans son journal à chaque appel : restreignez l'accès aux logs du LXC.
- N'autorisez le port 10086 que depuis le serveur IntranetAD (et votre poste d'admin). En HTTP, la clé et les `.conf` circulent en clair sur le LAN ; un avertissement s'affiche au démarrage.

## Sécurité

| Sujet | Choix du portail |
|---|---|
| Secrets | Aucun secret dans le code ni dans `appsettings.json`. Ils vont dans `appsettings.Local.json` (ACL restreinte au pool IIS et aux administrateurs) ou dans des variables d'environnement |
| Architecture | Une seule application : pas d'API intermédiaire ni de secret partagé entre deux composants. Chaque action est contrôlée côté serveur |
| LDAPS | Certificat vérifié, ou épinglé par son empreinte SHA-256 (`Ldap:CertificateThumbprint`). TLS vérifié partout ailleurs, sauf dérogation explicite signalée au démarrage |
| Rôles | Groupes AD dédiés, appartenance récursive, rôles séparés (portail, comptes, domaine, VPN) |
| Périmètre | Limité à `Ldap:ManagedBaseDn`. Comptes et groupes `adminCount=1` (Admins du domaine, etc.) intouchables. Un admin utilisateurs ne peut ni gérer un admin du portail ni modifier un groupe qui donne un rôle du portail. Impossible de se désactiver ou de se supprimer soi-même |
| Mot de passe imposé | Appliqué par l'AD : pas de session tant que le mot de passe n'est pas changé. Le changement passe par un ticket chiffré valable 10 minutes |
| Sessions | Revérification dans l'AD toutes les 5 min : un compte désactivé, verrouillé, expiré, supprimé ou réinitialisé perd sa session. Le compte de service ne peut pas ouvrir de session |
| Pterodactyl | Comptes retrouvés **uniquement par `external_id`** (= identifiant AD), jamais par email. Les comptes `root_admin` ne sont jamais modifiés |
| Journaux | Les corps de requête ne sont jamais journalisés. Journal d'audit en base et dans les logs (`AUDIT`) : qui, quoi, quelle cible, quelle IP ; export CSV protégé contre l'injection de formules |
| Données | Base SQLite dans `App_Data`, hors de la racine web |
| Navigateur | CSP stricte sans `unsafe-inline` (aucun script ni style inline), HSTS, `X-Frame-Options`, `nosniff`, `no-store` |
| Liens d'outils | URL d'outil et d'icône limitées à http(s) |

Aussi : protection CSRF sur tous les formulaires, cookies `HttpOnly`/`Secure`/`SameSite`, limitation des tentatives (par identifiant + IP et par IP seule), échappement LDAP (RFC 4515/4514) de chaque saisie.

## Prérequis

- Windows Server avec IIS et l'**ASP.NET Core 10 Hosting Bundle** (le script d'installation les installe si besoin).
- LDAPS actif sur un contrôleur de domaine (port 636, certificat installé).
- Un compte de service AD dédié, **sans** privilèges particuliers (pas Admins du domaine).
- Un reverse proxy HTTPS devant IIS.

### Droits du compte de service

Délégation sur l'OU gérée (le script propose de l'appliquer avec `dsacls`) :

- **Utilisateurs** : créer, supprimer, lire et écrire toutes les propriétés, *Réinitialiser le mot de passe*.
- **Groupes** : créer, supprimer, écrire `member`.
- **OU** : créer, supprimer, écrire `name`, `description` et les autorisations (`WRITE_DAC`), pour la protection contre la suppression accidentelle.
- Sur les groupes **hors** de l'OU gérée dont les membres doivent être gérables : écrire `member`.
- **Ordinateurs**, sur l'OU gérée et sur les conteneurs déclarés (ex. `CN=Computers`) : créer, supprimer (déplacement), écrire `managedBy` **uniquement**. Jamais « toutes les propriétés » sur les ordinateurs : écrire n'importe lequel de leurs attributs permet d'en prendre le contrôle.

Le droit « Modifier le mot de passe », utilisé pour le changement par l'utilisateur lui-même, est accordé à *Tout le monde* par défaut dans l'AD.

### Rôles

| Réglage | Droits |
|---|---|
| `Access:AdminGroups` | Tout, dont catalogue d'outils, paramètres, journal, Proxmox et WAPT |
| `Access:UserAdminGroups` | Comptes, machines (et VPN) |
| `Access:DomainAdminGroups` | Groupes, OU et machines |
| `Access:VpnAdminGroups` | VPN |

DN complets, appartenance imbriquée prise en compte. Le script demande (et peut créer) le groupe d'administration principal.

## Configuration

- `appsettings.json` : valeurs par défaut communes, **aucune valeur propre au site**. Il est remplacé à chaque mise à jour : ne le modifiez pas.
- `appsettings.Local.json` (à côté de `IntranetAD.dll`) : tout ce qui concerne votre AD, vos IP et vos clés. **Écrit par `deploy/Install-IntranetAD.ps1`** à partir de vos réponses, ACL restreinte au pool IIS et aux administrateurs, jamais inclus dans l'archive ni écrasé. Modèle : `appsettings.Local.example.json`.
- Autre possibilité pour les secrets : variables d'environnement `INTRANETAD_Ldap__BindPassword`, `INTRANETAD_WireGuard__ApiKey`, etc.

Sans `appsettings.Local.json`, l'application refuse de démarrer et le log indique le réglage manquant.

Certificat LDAPS : s'il est émis par une autorité approuvée au nom du DC, mettez le nom complet du DC dans `Ldap:Server` ; sinon (auto-signé, accès par IP) son empreinte SHA-256 est épinglée dans `Ldap:CertificateThumbprint`. Le script inspecte le certificat et choisit.

## Déploiement (IIS)

> Guide complet (script, installation manuelle, reverse proxy, tests, mises à jour, sauvegarde, dépannage) :
> **[docs/INSTALLATION-IIS.md](docs/INSTALLATION-IIS.md)**.

```bash
dotnet publish -c Release -r win-x64 --self-contained false -o publish
cd publish && zip -r ../IntranetAD.zip . && cd ..
```

Puis sur le serveur, PowerShell en administrateur, avec `IntranetAD.zip` et `deploy/Install-IntranetAD.ps1` dans le même dossier :

```powershell
powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1
```

Le script installe IIS et le Hosting Bundle si besoin, pose les questions (compte de service et mot de passe vérifiés auprès de l'AD, OU, groupe d'administration, proxies, hCaptcha, WGDashboard avec test de la clé API, Pterodactyl facultatif), puis configure le pool, le site, les droits NTFS et le pare-feu. Pour les mises à jour suivantes, `-Update` ne pose aucune question. Il sauvegarde l'installation, retire les anciens fichiers, déploie la nouvelle version, et restaure la sauvegarde automatiquement si le site ne démarre plus :

```powershell
powershell -ExecutionPolicy Bypass -File .\Install-IntranetAD.ps1 -Update
```

Les clés Data Protection (cookies) sont dans `App_Data/keys`, chiffrées par DPAPI. Gardez ce dossier lors des mises à jour, sinon toutes les sessions sont fermées.

## Remplacer un ancien portail

1. **Catalogue d'outils** : le script peut importer un fichier `intranet.sqlite` existant, s'il a le même schéma (table `tools`).
2. **Arrêtez l'ancienne application**, qui ne doit pas rester exposée en parallèle.
3. **Changez les secrets qu'elle connaissait** (compte de service, clés d'API, hCaptcha), surtout s'ils étaient stockés en clair.

Procédure complète : guide, section 10.

## Développement

```bash
dotnet run --environment Development
```

En développement, `Security:RequireHttps` vaut `false`. Il faut tout de même un AD joignable en LDAPS. Sous Linux, `System.DirectoryServices.Protocols` a besoin de `libldap` ; la protection des OU (descripteurs de sécurité) est prévue pour Windows.

## État

- **Compilation** : `dotnet build` et `dotnet publish -r win-x64` passent sans erreur ni avertissement. `dotnet list package --vulnerable` ne signale aucun paquet vulnérable.
- **Test de démarrage (Linux, sans AD)** : l'application démarre, `/health` répond, la page de connexion s'affiche avec son jeton anti-CSRF. Les pages privées redirigent vers la connexion, `appsettings.json` n'est pas servi, un POST sans jeton est rejeté (400), et les en-têtes de sécurité sont présents.
- **Testé contre un vrai AD** (Windows Server, IIS) : connexion LDAPS, connexion des utilisateurs, pages d'administration, WGDashboard. Avant chaque mise en production, suivre la section 6 de [docs/INSTALLATION-IIS.md](docs/INSTALLATION-IIS.md).
- **Tableau de bord, journal d'audit, Proxmox, état des services** (nouveaux) : compilés et testés sans AD, contre un faux serveur Proxmox en HTTPS (jeton, épinglage du certificat, comptes, désactivation, synchronisation du royaume et son journal), avec le journal d'audit (filtres, pagination, purge), la migration de la base et les tests de disponibilité. Les pages elles-mêmes n'ont pas encore été affichées avec un vrai compte AD, ni l'API d'un vrai Proxmox appelée.

- **Machines** : compilé, pages protégées vérifiées ; les recherches, l'attribution et le déplacement dans l'AD ne sont pas encore testés contre un vrai AD.
- **WAPT** : client testé contre un faux serveur WAPT qui reproduit le protocole relevé dans le code de WAPT 2.7 (certificat client signé à la connexion, cookie de session, liste des postes, paquets). Pas encore testé contre un vrai serveur WAPT, ni sous Windows : le passage de la clé temporaire par SChannel reste à vérifier.

## Licence

Code sous licence **MIT** : voir [LICENSE](LICENSE).

Les polices **IBM Plex Sans** et **IBM Plex Mono** (`wwwroot/fonts/`) restent sous leur propre licence, la SIL Open Font License 1.1 : voir [wwwroot/fonts/OFL.txt](wwwroot/fonts/OFL.txt).
