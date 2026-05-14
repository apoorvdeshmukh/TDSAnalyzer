using TDSAnalyzer.Proxy;

Console.OutputEncoding = System.Text.Encoding.UTF8;

// ─── Parse command-line arguments ────────────────────────────────────────────
int listenPort = 11433;
string serverHost = "localhost";
int serverPort = 1433;
bool verbose = false;
bool hexDump = false;
string? dumpFile = null;
string? logFile = null;
string? readFile = null;

for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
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
var proxy = new TdsProxy(
    new ProxyOptions
    {
        ListenPort = listenPort,
        ServerHost = serverHost,
        ServerPort = serverPort,
        Verbose = verbose,
        HexDump = hexDump,
        DumpFile = dumpFile,
        LogFile = logFile
    },
    cts.Token);

await proxy.RunAsync();
return 0;

static void PrintUsage()
{
    Console.WriteLine("""
        TDSAnalyzer — TDS packet inspection proxy for on-premises SQL Server

        Usage:
          TDSAnalyzer [options]

        Options:
          --listen-port <port>   Port to listen on (default: 11433)
          --server <host>        Target SQL Server hostname or IP (default: localhost)
          --server-port <port>   Target SQL Server port (default: 1433)
          --verbose, -v          Show detailed TDS token information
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
          --help, -h             Show this help message

        Prerequisites:
          - SQL Server on-premises with Force Encryption = No
          - Client connecting with Encrypt=false

        Examples:
          TDSAnalyzer --server sqlserver.local
          TDSAnalyzer --listen-port 14330 --server 192.168.1.10 --server-port 1433
          TDSAnalyzer --server sqlserver.local --verbose
          TDSAnalyzer --server sqlserver.local --dump capture.tdscap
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
