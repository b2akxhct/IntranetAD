using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace IntranetAD.Infrastructure;

/// <summary>Comparaison d'un certificat avec une empreinte SHA-256 épinglée (« AB:CD… », « abcd… »).</summary>
public static class CertificatePin
{
    public static bool Matches(X509Certificate2 certificate, string expectedSha256)
    {
        var expected = Normalize(expectedSha256);
        var actual = certificate.GetCertHashString(HashAlgorithmName.SHA256);
        return expected.Length == 64
            && CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(expected), System.Text.Encoding.ASCII.GetBytes(actual));
    }

    public static string Normalize(string thumbprint) =>
        new string(thumbprint.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
}
