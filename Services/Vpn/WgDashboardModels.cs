namespace IntranetAD.Services.Vpn;

/// <summary>Interface WireGuard gérée par WGDashboard (ex. wg0).</summary>
public sealed record WgConfiguration(
    string Name,
    bool Running,
    string Address,
    string ListenPort,
    int ConnectedPeers,
    int TotalPeers,
    double TotalDataGb,
    string Protocol);

/// <summary>Tâche planifiée WGDashboard sur un peer (coupure à une date ou au-delà d'un volume).</summary>
public sealed record WgJob(string JobId, string Field, string Operator, string Value, string Action)
{
    public bool IsDate => Field == "date";

    public string Label
    {
        get
        {
            var what = Action switch
            {
                "restrict" => "Désactivation",
                "delete" => "Suppression",
                "reset_total_data_usage" => "Remise à zéro du trafic",
                _ => Action,
            };
            var when = IsDate
                ? $"le {Value}"
                : $"au-delà de {Value} Go ({Field switch { "total_receive" => "reçus", "total_sent" => "envoyés", _ => "au total" }})";
            return $"{what} {when}";
        }
    }
}

/// <summary>Peer WireGuard tel que vu par WGDashboard.</summary>
public sealed class WgPeer
{
    public required string Configuration { get; init; }
    public required string Id { get; init; }            // clé publique
    public string Name { get; init; } = "";
    public string AllowedIp { get; init; } = "";         // adresse du peer côté serveur (ex. 10.0.0.2/32)
    public string Dns { get; init; } = "";
    public string EndpointAllowedIp { get; init; } = ""; // routes envoyées dans le tunnel côté client
    public int Mtu { get; init; }
    public int Keepalive { get; init; }
    public string Status { get; init; } = "stopped";     // running = handshake récent
    public string LatestHandshake { get; init; } = "";
    public string Endpoint { get; init; } = "";
    public double TotalDataGb { get; init; }
    public double ReceivedGb { get; init; }
    public double SentGb { get; init; }
    public string Notes { get; init; } = "";
    public bool Restricted { get; init; }
    public IReadOnlyList<WgJob> Jobs { get; init; } = [];
    public bool HasPresharedKey => PresharedKey.Length > 0;

    // Nécessaires à updatePeerSettings (l'API exige de les renvoyer) : jamais affichés ni journalisés.
    internal string PrivateKey { get; init; } = "";
    internal string PresharedKey { get; init; } = "";

    public bool Connected => !Restricted && Status == "running";
}

public sealed record WgNewPeer(
    string Name,
    string? Address,            // vide = première IP libre
    string? Dns,
    string? EndpointAllowedIp,
    int? Mtu,
    int? Keepalive,
    bool PresharedKey,
    string? Notes);

public sealed record WgPeerSettings(
    string Name,
    string AllowedIp,
    string Dns,
    string EndpointAllowedIp,
    int Mtu,
    int Keepalive,
    string Notes);

public sealed record WgConfigFile(string FileName, string Content);

/// <summary>Erreur WGDashboard traduite en message affichable.</summary>
public sealed class WgDashboardException(string message, Exception? inner = null) : Exception(message, inner);
