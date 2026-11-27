using QRCoder;

namespace IntranetAD.Services.Vpn;

/// <summary>QR code PNG en data: URI (autorisé par la CSP img-src data:), généré côté serveur.</summary>
public static class QrCodes
{
    public static string PngDataUri(string content)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(content, QRCodeGenerator.ECCLevel.M);
        var png = new PngByteQRCode(data).GetGraphic(6);
        return "data:image/png;base64," + Convert.ToBase64String(png);
    }
}
