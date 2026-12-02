using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TDSAnalyzer.Proxy;

/// <summary>
/// Certificate helpers for TLS interception: the certificate the proxy presents to
/// clients, and the optional pinned SQL Server certificate.
/// </summary>
internal static class TlsSupport
{
    /// <summary>Schannel cannot use ephemeral keys for server auth; certificates are round-tripped through a PFX with this password.</summary>
    private const string TransientPassword = "tdsanalyzer";

    /// <summary>
    /// Loads the proxy's server certificate (PKCS#12, or PEM certificate with a PEM private
    /// key in <paramref name="keyPath"/> or in the same file), or generates an in-memory
    /// self-signed RSA-2048 certificate (CN=TDSAnalyzer Proxy) valid for localhost,
    /// the target server host and this machine's name.
    /// </summary>
    public static X509Certificate2 LoadOrCreateProxyCertificate(string? certPath, string? keyPath, string? password, string serverHost, out bool generated)
    {
        if (certPath is not null)
        {
            generated = false;
            return LoadProxyCertificate(certPath, keyPath, password);
        }

        generated = true;
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=TDSAnalyzer Proxy", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        san.AddIpAddress(IPAddress.IPv6Loopback);
        san.AddDnsName(Environment.MachineName);
        if (IPAddress.TryParse(serverHost, out var serverIp))
        {
            if (!IPAddress.IsLoopback(serverIp))
                san.AddIpAddress(serverIp);
        }
        else if (!serverHost.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            san.AddDnsName(serverHost);
        }

        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, critical: false));

        using X509Certificate2 selfSigned = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        return WithUsableKey(selfSigned);
    }

    private static X509Certificate2 LoadProxyCertificate(string certPath, string? keyPath, string? password)
    {
        string certText = File.ReadAllText(certPath, System.Text.Encoding.ASCII);
        bool certIsPem = certText.Contains("-----BEGIN ", StringComparison.Ordinal);

        if (keyPath is null && !certIsPem)
        {
            var pfx = new X509Certificate2(certPath, password, X509KeyStorageFlags.Exportable);
            if (!pfx.HasPrivateKey)
            {
                pfx.Dispose();
                throw new InvalidOperationException($"Certificate '{certPath}' has no private key; --tls-cert needs a PFX/PKCS#12 file that includes it, or a PEM certificate plus --tls-key.");
            }
            return pfx;
        }

        string keyText = keyPath is null ? certText : File.ReadAllText(keyPath, System.Text.Encoding.ASCII);
        X509Certificate2 pem;
        if (keyText.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal))
        {
            if (password is null)
                throw new InvalidOperationException("The private key is encrypted; pass its password with --tls-cert-password (or TDSANALYZER_TLS_CERT_PASSWORD).");
            pem = X509Certificate2.CreateFromEncryptedPem(certText, keyText, password);
        }
        else if (keyText.Contains("-----BEGIN ", StringComparison.Ordinal) && keyText.Contains("PRIVATE KEY-----", StringComparison.Ordinal))
        {
            pem = X509Certificate2.CreateFromPem(certText, keyText);
        }
        else
        {
            throw new InvalidOperationException($"No PEM private key found in '{keyPath ?? certPath}'; pass the key file with --tls-key.");
        }

        using (pem)
            return WithUsableKey(pem);
    }

    private static X509Certificate2 WithUsableKey(X509Certificate2 certificate) =>
        new(certificate.Export(X509ContentType.Pfx, TransientPassword), TransientPassword, X509KeyStorageFlags.Exportable);

    /// <summary>
    /// Writes the proxy certificate so clients can trust or reuse it: a .pfx/.p12 path gets
    /// PKCS#12 including the private key (protected by <paramref name="password"/> when given),
    /// any other path gets the public certificate as PEM.
    /// </summary>
    public static void ExportProxyCertificate(X509Certificate2 certificate, string path, string? password)
    {
        string extension = Path.GetExtension(path);
        bool withPrivateKey = extension.Equals(".pfx", StringComparison.OrdinalIgnoreCase)
                           || extension.Equals(".p12", StringComparison.OrdinalIgnoreCase);

        byte[] content = withPrivateKey
            ? certificate.Export(X509ContentType.Pfx, password)
            : System.Text.Encoding.ASCII.GetBytes(certificate.ExportCertificatePem() + "\n");

        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (withPrivateKey && !OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var stream = new FileStream(path, options);
        stream.Write(content);
    }

    /// <summary>Loads the SQL Server public certificate (DER or PEM) used for pinning.</summary>
    public static X509Certificate2 LoadServerCertificate(string path) => new(path);

    public static byte[] Sha256Hash(X509Certificate certificate) => SHA256.HashData(certificate.GetRawCertData());

    public static string Sha256Thumbprint(X509Certificate certificate) => Convert.ToHexString(Sha256Hash(certificate));

    /// <summary>Parses a SHA-256 certificate hash given as 64 hex digits, optionally separated by ':', '-' or spaces.</summary>
    public static bool TryParseSha256(string text, out byte[] hash)
    {
        string compact = new(text.Where(c => c is not (':' or '-' or ' ')).ToArray());
        hash = [];
        if (compact.Length != SHA256.HashSizeInBytes * 2 || !compact.All(Uri.IsHexDigit))
            return false;
        hash = Convert.FromHexString(compact);
        return true;
    }

    /// <summary>True when <paramref name="presented"/> has exactly the pinned SHA-256 hash.</summary>
    public static bool MatchesPinned(X509Certificate presented, byte[] pinnedSha256) =>
        CryptographicOperations.FixedTimeEquals(Sha256Hash(presented), pinnedSha256);
}
