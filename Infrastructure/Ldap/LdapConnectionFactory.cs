using System.DirectoryServices.Protocols;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using IntranetAD.Options;
using Microsoft.Extensions.Options;

namespace IntranetAD.Infrastructure.Ldap;

/// <summary>
/// Ouvre des connexions LDAPS liées (bind). Une connexion par opération : simple et thread-safe.
/// Le chiffrement est obligatoire (indispensable pour les mots de passe AD).
/// </summary>
public sealed class LdapConnectionFactory(IOptions<LdapOptions> options, ILogger<LdapConnectionFactory> logger)
{
    private readonly LdapOptions _o = options.Value;

    public LdapConnection CreateServiceConnection() => Create(new NetworkCredential(_o.BindDn, _o.BindPassword));

    public LdapConnection Create(NetworkCredential credential)
    {
        var identifier = new LdapDirectoryIdentifier(_o.Server, _o.Port, fullyQualifiedDnsHostName: false, connectionless: false);
        var conn = new LdapConnection(identifier)
        {
            AuthType = AuthType.Basic,
            Timeout = TimeSpan.FromSeconds(_o.TimeoutSeconds),
        };

        try
        {
            conn.SessionOptions.ProtocolVersion = 3;
            conn.SessionOptions.SecureSocketLayer = true;
            conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;

            // Sans empreinte ni dérogation : validation standard (chaîne de confiance + nom du serveur).
            if (!string.IsNullOrWhiteSpace(_o.CertificateThumbprint) || _o.AllowInvalidCertificate)
                conn.SessionOptions.VerifyServerCertificate = VerifyCertificate;

            conn.Bind(credential);
            return conn;
        }
        catch
        {
            conn.Dispose();
            throw;
        }
    }

    private bool VerifyCertificate(LdapConnection _, X509Certificate certificate)
    {
        if (string.IsNullOrWhiteSpace(_o.CertificateThumbprint))
            return true; // AllowInvalidCertificate explicitement activé (avertissement au démarrage)

        var expected = Normalize(_o.CertificateThumbprint);
        var actual = certificate.GetCertHashString(HashAlgorithmName.SHA256);
        var ok = CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.ASCII.GetBytes(expected),
            System.Text.Encoding.ASCII.GetBytes(actual.ToUpperInvariant()));

        if (!ok)
            logger.LogError("Certificat LDAPS refusé : empreinte SHA-256 {Actual} différente de celle configurée.", actual);
        return ok;
    }

    private static string Normalize(string thumbprint) =>
        new string(thumbprint.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
}
