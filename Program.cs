using TDSAnalyzer.Tds;
using TDSAnalyzer.Proxy;

Console.OutputEncoding = System.Text.Encoding.UTF8;

// ─── Parse command-line arguments ────────────────────────────────────────────
int listenPort = 11433;
string serverHost = "localhost";
int serverPort = 1433;
bool loopback = false;
bool verbose = false;
bool hexDump = false;
string? dumpFile = null;
string? logFile = null;
string? readFile = null;
bool tlsIntercept = false;
string? tlsCertFile = null;
string? tlsKeyFile = null;
string? tlsCertPassword = null;
string? tlsExportCertFile = null;
string? serverCertFile = null;
string? serverCertSha256 = null;

for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--loopback":
            loopback = true;
            break;
        case "--listen-port" when i + 1 < args.Length:
            if (!int.TryParse(args[++i], out listenPort))
            {
                Console.Error.WriteLine($"Invalid listen port value: '{args[i]}'");
                return 1;
            }
            break;
        case "--server" when i + 1 < args.Length:
            serverHost = args[++i];
            break;
        case "--server-port" when i + 1 < args.Length:
            if (!int.TryParse(args[++i], out serverPort))
            {
                Console.Error.WriteLine($"Invalid server port value: '{args[i]}'");
                return 1;
            }
            break;
        case "--format":
            if (++i >= args.Length || !Enum.TryParse<TraceFormat>(args[i], true, out var format) || !Enum.IsDefined(format))
            {
                Console.Error.WriteLine("Expected --format tree, timeline or exchange");
                return 1;
            }
            TraceRenderer.Format = format;
            break;
        case "--verbose":
        case "-v":
            verbose = true;
            break;
        case "--hex":
            hexDump = true;
            break;
        case "--dump" when i + 1 < args.Length:
            dumpFile = args[++i];
            break;
        case "--log" when i + 1 < args.Length:
            logFile = args[++i];
            break;
        case "--read" when i + 1 < args.Length:
            readFile = args[++i];
            break;
        case "--tls":
            tlsIntercept = true;
            break;
        case "--tls-cert" when i + 1 < args.Length:
            tlsCertFile = args[++i];
            break;
        case "--tls-key" when i + 1 < args.Length:
            tlsKeyFile = args[++i];
            break;
        case "--tls-cert-password" when i + 1 < args.Length:
            tlsCertPassword = args[++i];
            break;
        case "--tls-export-cert" when i + 1 < args.Length:
            tlsExportCertFile = args[++i];
            break;
        case "--server-cert" when i + 1 < args.Length:
            serverCertFile = args[++i];
            break;
        case "--server-cert-sha256" when i + 1 < args.Length:
            serverCertSha256 = args[++i];
            break;
        case "--help":
        case "-h":
            PrintUsage();
            return 0;
        default:
            Console.Error.WriteLine($"Unknown argument: {args[i]}");
            PrintUsage();
            return 1;
    }
}

// ─── Graceful shutdown on Ctrl+C ─────────────────────────────────────────────
using CancellationTokenSource cts = new();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    Console.WriteLine("\n[INFO] Shutting down...");
    cts.Cancel();
};

// ─── Read dump file mode ──────────────────────────────────────────────────
if (readFile is not null)
{
    if (!File.Exists(readFile))
    {
        Console.Error.WriteLine($"File not found: {readFile}");
        return 1;
    }

    // Detect format by magic bytes (more reliable than extension)
    byte[] sniff = new byte[4];
    using (var sniffFs = new FileStream(readFile, FileMode.Open, FileAccess.Read, FileShare.Read))
    {
        int read = await sniffFs.ReadAsync(sniff.AsMemory(0, 4));
        if (read < 4)
        {
            Console.Error.WriteLine($"File too small to identify: {readFile}");
            return 1;
        }
    }

    uint magicBe = (uint)((sniff[0] << 24) | (sniff[1] << 16) | (sniff[2] << 8) | sniff[3]);
    uint magicLe = (uint)((sniff[3] << 24) | (sniff[2] << 16) | (sniff[1] << 8) | sniff[0]);
    bool isPcap = magicLe == 0xA1B2C3D4 || magicLe == 0xD4C3B2A1
                || magicLe == 0xA1B23C4D || magicLe == 0x4D3CB2A1;
    bool isPcapNg = magicBe == 0x0A0D0D0A;

    // If --log is supplied, tee Console.Out to both terminal and file so the
    // existing Console.WriteLine calls in the readers fan out to both sinks.
    TextWriter originalOut = Console.Out;
    StreamWriter? logWriter = null;
    if (logFile is not null)
    {
        try
        {
            logWriter = new StreamWriter(logFile, append: false, encoding: System.Text.Encoding.UTF8) { AutoFlush = true };
            Console.SetOut(new TeeTextWriter(originalOut, logWriter));
            Console.WriteLine($"[INFO] Writing translated output to {logFile}");
            if (isPcap || isPcapNg)
            {
                Console.WriteLine($"[INFO] Per-connection logs will be written alongside as {Path.GetFileNameWithoutExtension(logFile)}_NNN{(string.IsNullOrEmpty(Path.GetExtension(logFile)) ? ".txt" : Path.GetExtension(logFile))}");
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Failed to open log file '{logFile}': {ex.Message}");
            return 1;
        }
    }

    try
    {
        if (isPcap || isPcapNg)
        {
            await PcapReader.ReadPcapAsync(readFile, verbose, hexDump, serverPort, logFile);
        }
        else
        {
            await DumpReader.ReadDumpAsync(readFile, verbose, hexDump);
        }
    }
    finally
    {
        if (logWriter is not null)
        {
            Console.SetOut(originalOut);
            logWriter.Dispose();
        }
    }
    return 0;
}

// ─── Run the proxy ────────────────────────────────────────────────────────────
if (!tlsIntercept && (tlsCertFile is not null || tlsKeyFile is not null || tlsCertPassword is not null
                      || tlsExportCertFile is not null || serverCertFile is not null || serverCertSha256 is not null))
{
    Console.Error.WriteLine("--tls-cert, --tls-key, --tls-cert-password, --tls-export-cert, --server-cert and --server-cert-sha256 only take effect together with --tls.");
    return 1;
}
if (tlsKeyFile is not null && tlsCertFile is null)
{
    Console.Error.WriteLine("--tls-key needs --tls-cert (the PEM certificate that belongs to the key).");
    return 1;
}
if (serverCertFile is not null && serverCertSha256 is not null)
{
    Console.Error.WriteLine("Use either --server-cert or --server-cert-sha256, not both.");
    return 1;
}
if (serverCertSha256 is not null && !TlsSupport.TryParseSha256(serverCertSha256, out _))
{
    Console.Error.WriteLine("--server-cert-sha256 must be 64 hex digits (separators ':', '-' and spaces are allowed).");
    return 1;
}
foreach (string? certPath in new[] { tlsCertFile, tlsKeyFile, serverCertFile })
{
    if (certPath is not null && !File.Exists(certPath))
    {
        Console.Error.WriteLine($"Certificate file not found: {certPath}");
        return 1;
    }
}
if (tlsIntercept)
    tlsCertPassword ??= Environment.GetEnvironmentVariable("TDSANALYZER_TLS_CERT_PASSWORD");

var proxy = new TdsProxy(
    new ProxyOptions
    {
        ListenAddress = loopback ? System.Net.IPAddress.Loopback : System.Net.IPAddress.Any,
        ListenPort = listenPort,
        ServerHost = serverHost,
        ServerPort = serverPort,
        Verbose = verbose,
        HexDump = hexDump,
        DumpFile = dumpFile,
        LogFile = logFile,
        TlsIntercept = tlsIntercept,
        TlsCertFile = tlsCertFile,
        TlsKeyFile = tlsKeyFile,
        TlsCertPassword = tlsCertPassword,
        TlsExportCertFile = tlsExportCertFile,
        ServerCertFile = serverCertFile,
        ServerCertSha256 = serverCertSha256
    },
    cts.Token);

try
{
    await proxy.RunAsync();
}
catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or InvalidOperationException or IOException or ArgumentException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"Failed to start proxy: {ex.Message}");
    return 1;
}
return 0;

static void PrintUsage()
{
    Console.WriteLine("""
        TDSAnalyzer — TDS packet inspection proxy for on-premises SQL Server

        Usage:
          TDSAnalyzer [options]

        Options:
          --loopback             Accept only local IPv4 connections
          --listen-port <port>   Port to listen on (default: 11433)
          --server <host>        Target SQL Server hostname or IP (default: localhost)
          --server-port <port>   Target SQL Server port (default: 1433)
          --format <view>        tree (default), timeline or exchange
          --verbose, -v          Compatibility flag (tree is now the default)
          --hex                  Show hex dump of each packet payload
          --dump <filepath>      Write per-connection dump files (e.g. capture_001.tdscap)
          --log <filepath>       Write human-readable logs. In proxy mode this becomes
                                 per-connection (e.g. capture_001.txt). With --read on a
                                 .tdscap file, the output is written to the given file
                                 as-is. With --read on a .pcap/.pcapng file, the combined
                                 output goes to the given file AND a per-connection file
                                 (capture_001.txt, capture_002.txt, …) is created for
                                 each TDS conversation. Output is also echoed to console.
          --read <filepath>      Read a capture file offline (.tdscap, .pcap, or .pcapng).
                                 Use --server-port to identify the SQL side of pcap flows.
          --tls                  Intercept TLS (proxy mode only). The proxy terminates the
                                 client's TLS session with its own certificate and opens a
                                 separate TLS session to SQL Server, so encrypted traffic
                                 is decoded, logged and dumped as plaintext TDS.
          --tls-cert <file>      Certificate presented to clients: a PKCS#12 file (.pfx/.p12)
                                 with its private key, or a PEM certificate (private key
                                 in the same file or given with --tls-key).
                                 Default: a generated self-signed certificate.
          --tls-key <file>       PEM private key for a PEM --tls-cert.
          --tls-cert-password <password>
                                 Password for the --tls-cert PKCS#12 file or an encrypted
                                 PEM private key, and for a .pfx/.p12 --tls-export-cert.
                                 Alternative: environment variable
                                 TDSANALYZER_TLS_CERT_PASSWORD (keeps it out of the
                                 process list and shell history).
          --tls-export-cert <file>
                                 Write the proxy certificate to a file. A .pfx/.p12 path
                                 gets PKCS#12 including the private key (reuse it later
                                 with --tls-cert); any other path gets the public
                                 certificate as PEM so clients can trust it.
          --server-cert <file>   SQL Server public certificate (DER or PEM: .cer/.crt/.pem).
                                 The proxy only accepts a server presenting exactly this
                                 certificate. Without a pin, any server certificate is
                                 accepted.
          --server-cert-sha256 <hex>
                                 Pin the SQL Server certificate by its SHA-256 hash
                                 (64 hex digits, ':' '-' or spaces allowed) instead of
                                 providing the file.
          --help, -h             Show this help message

        Prerequisites:
          - Without --tls: SQL Server with Force Encryption = No and a client using
            Encrypt=false (encrypted traffic cannot be decoded in this mode).
          - With --tls: the client must trust the proxy certificate, e.g. connect with
            TrustServerCertificate=true. Logs and dump files then contain decrypted
            traffic, including credentials sent in Login7 packets.

        Examples:
          TDSAnalyzer --server sqlserver.local
          TDSAnalyzer --listen-port 14330 --server 192.168.1.10 --server-port 1433
          TDSAnalyzer --server sqlserver.local --verbose
          TDSAnalyzer --server sqlserver.local --dump capture.tdscap
          TDSAnalyzer --server sqlserver.local --tls --server-cert sql-cert.cer --verbose
          TDSAnalyzer --server sqlserver.local --tls --tls-cert proxy.pfx --tls-cert-password secret
          TDSAnalyzer --read capture.tdscap --verbose
          TDSAnalyzer --read traffic.pcapng --server-port 1433 --verbose
          TDSAnalyzer --read traffic.pcapng --server-port 1433 --log translated.txt
        """);
}

/// <summary>
/// TextWriter that fans every write out to two underlying writers.
/// Used to tee Console.Out to both the terminal and a log file when --log is
/// combined with --read.
/// </summary>
internal sealed class TeeTextWriter : TextWriter
{
    private readonly TextWriter _a;
    private readonly TextWriter _b;
    private readonly object _lock = new();

    public TeeTextWriter(TextWriter a, TextWriter b)
    {
        _a = a;
        _b = b;
    }

    public override System.Text.Encoding Encoding => _a.Encoding;

    public override void Write(char value)
    {
        lock (_lock) { _a.Write(value); _b.Write(value); }
    }

    public override void Write(string? value)
    {
        lock (_lock) { _a.Write(value); _b.Write(value); }
    }

    public override void WriteLine(string? value)
    {
        lock (_lock) { _a.WriteLine(value); _b.WriteLine(value); }
    }

    public override void WriteLine()
    {
        lock (_lock) { _a.WriteLine(); _b.WriteLine(); }
    }

    public override void Flush()
    {
        lock (_lock) { _a.Flush(); _b.Flush(); }
    }
}
