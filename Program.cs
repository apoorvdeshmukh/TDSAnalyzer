using TDSAnalyzer.Proxy;

// ─── Parse command-line arguments ────────────────────────────────────────────
int listenPort = 11433;
string serverHost = "localhost";
int serverPort = 1433;
bool verbose = false;
string? dumpFile = null;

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
        case "--dump" when i + 1 < args.Length:
            dumpFile = args[++i];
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

// ─── Run the proxy ────────────────────────────────────────────────────────────
var proxy = new TdsProxy(
    new ProxyOptions
    {
        ListenPort = listenPort,
        ServerHost = serverHost,
        ServerPort = serverPort,
        Verbose = verbose,
        DumpFile = dumpFile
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
          --verbose, -v          Show hex dump of each packet payload
          --dump <filepath>      Write raw captured packets to a binary file
          --help, -h             Show this help message

        Prerequisites:
          - SQL Server on-premises with Force Encryption = No
          - Client connecting with Encrypt=false

        Examples:
          TDSAnalyzer --server sqlserver.local
          TDSAnalyzer --listen-port 14330 --server 192.168.1.10 --server-port 1433
          TDSAnalyzer --server sqlserver.local --verbose
          TDSAnalyzer --server sqlserver.local --dump capture.tdscap
        """);
}
