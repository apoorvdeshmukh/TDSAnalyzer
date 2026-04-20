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
bool passthrough = false;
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
        case "--passthrough":
            passthrough = true;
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
    await DumpReader.ReadDumpAsync(readFile, verbose, hexDump);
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
        LogFile = logFile,
        Passthrough = passthrough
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
          --log <filepath>       Write per-connection human-readable logs (e.g. capture_001.txt)
          --passthrough          Pure proxy mode: forward bytes as-is, parse on the side
          --read <filepath>      Read and display a .tdscap dump file offline
          --help, -h             Show this help message

        Prerequisites:
          - SQL Server on-premises with Force Encryption = No
          - Client connecting with Encrypt=false

        Modes:
          Default (inspect)      Reads complete TDS packets before forwarding
          --passthrough          Forwards raw bytes immediately, parses best-effort

        Examples:
          TDSAnalyzer --server sqlserver.local
          TDSAnalyzer --listen-port 14330 --server 192.168.1.10 --server-port 1433
          TDSAnalyzer --server sqlserver.local --verbose
          TDSAnalyzer --server sqlserver.local --dump capture.tdscap
        """);
}
