using System.Net;
using System.Net.Sockets;
using TDSAnalyzer.Tds;

namespace TDSAnalyzer.Proxy;

/// <summary>
/// Direction of a TDS packet relative to the proxy.
/// </summary>
public enum PacketDirection
{
    ClientToServer,
    ServerToClient
}

/// <summary>
/// Configuration for the TDS proxy.
/// </summary>
public sealed class ProxyOptions
{
    public int ListenPort { get; init; } = 11433;
    public string ServerHost { get; init; } = "localhost";
    public int ServerPort { get; init; } = 1433;
    public bool Verbose { get; init; }
    public bool HexDump { get; init; }
    public string? DumpFile { get; init; }
    public string? LogFile { get; init; }
}

/// <summary>
/// Writes lines to both the console and an optional per-connection text log file.
/// Thread-safe for concurrent C→S / S→C writers via internal lock.
///
/// Per-packet output is written via <see cref="WriteOrdered"/> using a monotonically
/// increasing sequence number assigned at byte-arrival time (see <see cref="NextSequence"/>).
/// The logger holds back later-sequence blocks until earlier ones arrive, so the
/// file order always matches the order the proxy actually received the bytes —
/// not the order in which the two concurrent forwarding tasks happened to win
/// the logger lock.
///
/// A process-wide <see cref="_consoleLock"/> additionally serializes console emission
/// across every connection so multi-line packet blocks from different connections
/// never interleave on stdout. Per-connection file writes are protected only by
/// the per-instance <c>_lock</c> (separate files cannot collide with each other).
/// </summary>
sealed class ConnectionLogger : IDisposable
{
    private readonly StreamWriter? _writer;
    private readonly object _lock = new();
    private static readonly object _consoleLock = new();
    private int _sequenceCounter;
    private int _nextExpected = 1;
    private readonly SortedDictionary<int, IReadOnlyList<string>> _pending = new();

    public ConnectionLogger(string? logPath)
    {
        if (logPath is not null)
            _writer = new StreamWriter(logPath, append: false, encoding: System.Text.Encoding.UTF8) { AutoFlush = true };
    }

    /// <summary>
    /// Reserves the next sequence number for a packet about to be processed.
    /// Call this immediately after <c>ReadAsync</c> returns so the sequence reflects
    /// the true byte-arrival order across both forwarding directions.
    /// </summary>
    public int NextSequence() => Interlocked.Increment(ref _sequenceCounter);

    public void WriteLine(string line)
    {
        lock (_lock)
        {
            lock (_consoleLock) { Console.WriteLine(line); }
            if (_writer is not null)
                _writer.WriteLine(line);
        }
    }

    /// <summary>
    /// Writes multiple lines as one atomic unit, bypassing sequence ordering.
    /// Use this only for connection-level events (open, close, errors) that
    /// are not part of the per-packet stream.
    /// </summary>
    public void WriteLines(IEnumerable<string> lines)
    {
        // Materialize once so we can hold the console lock for the shortest
        // possible window while still emitting the whole block atomically.
        var snapshot = lines as IReadOnlyList<string> ?? lines.ToList();
        lock (_lock)
        {
            lock (_consoleLock)
            {
                foreach (string line in snapshot)
                    Console.WriteLine(line);
            }
            if (_writer is not null)
            {
                foreach (string line in snapshot)
                    _writer.WriteLine(line);
            }
        }
    }

    /// <summary>
    /// Enqueues <paramref name="lines"/> tagged with <paramref name="sequence"/>.
    /// Blocks are written to the console and log file in strict sequence order;
    /// later sequences are held back until all earlier sequences have arrived.
    /// Empty <paramref name="lines"/> still advances the sequence (used when a
    /// <c>ReadAsync</c> produced no complete TDS packet).
    /// </summary>
    public void WriteOrdered(int sequence, IReadOnlyList<string> lines)
    {
        lock (_lock)
        {
            _pending[sequence] = lines;
            while (_pending.TryGetValue(_nextExpected, out var ready))
            {
                // Hold the process-wide console lock for the duration of this
                // block so other connections' blocks cannot wedge in between
                // our header line and its body lines.
                lock (_consoleLock)
                {
                    foreach (var line in ready)
                        Console.WriteLine(line);
                }
                if (_writer is not null)
                {
                    foreach (var line in ready)
                        _writer.WriteLine(line);
                }
                _pending.Remove(_nextExpected);
                _nextExpected++;
            }
        }
    }

    /// <summary>
    /// Force-flushes any pending blocks (in sequence order) without waiting for
    /// missing predecessors. Used on connection close to avoid losing data if
    /// one direction was torn down before its sequence number could be filled.
    /// </summary>
    public void FlushPending()
    {
        lock (_lock)
        {
            foreach (var kvp in _pending)
            {
                lock (_consoleLock)
                {
                    foreach (var line in kvp.Value)
                        Console.WriteLine(line);
                }
                if (_writer is not null)
                {
                    foreach (var line in kvp.Value)
                        _writer.WriteLine(line);
                }
            }
            _pending.Clear();
            _nextExpected = _sequenceCounter + 1;
        }
    }

    public void Dispose() => _writer?.Dispose();
}

/// <summary>
/// TCP proxy that sits between a TDS client and an on-premises SQL Server.
/// All TDS packets are inspected and logged in human-readable form.
/// </summary>
public sealed class TdsProxy
{
    private readonly ProxyOptions _options;
    private TcpListener? _listener;
    private readonly CancellationToken _cancellationToken;
    private int _connectionCounter;

    public TdsProxy(ProxyOptions options, CancellationToken cancellationToken)
    {
        _options = options;
        _cancellationToken = cancellationToken;
    }

    public async Task RunAsync()
    {
        if (_options.DumpFile is not null)
            Console.WriteLine($"[INFO] Per-connection dump files will be written to: {_options.DumpFile} (e.g. capture_001.tdscap)");
        if (_options.LogFile is not null)
            Console.WriteLine($"[INFO] Per-connection log files will be written to: {_options.LogFile} (e.g. capture_001.txt)");

        _listener = new TcpListener(IPAddress.Any, _options.ListenPort);
        _listener.Start();
        Console.WriteLine($"[INFO] TDSAnalyzer listening on port {_options.ListenPort}");
        Console.WriteLine($"[INFO] Forwarding to {_options.ServerHost}:{_options.ServerPort}");
        Console.WriteLine($"[INFO] Press Ctrl+C to stop.");
        Console.WriteLine();

        try
        {
            while (!_cancellationToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                int connId = Interlocked.Increment(ref _connectionCounter);
                // Handle each connection on a background task
                _ = Task.Run(() => HandleConnectionAsync(client, connId), _cancellationToken);
            }
        }
        finally
        {
            _listener.Stop();
            Console.WriteLine("[INFO] Proxy stopped.");
        }
    }

    private async Task HandleConnectionAsync(TcpClient clientTcp, int connId)
    {
        string connTag = $"Conn#{connId:D3}";
        string clientEndpoint = clientTcp.Client.RemoteEndPoint?.ToString() ?? "unknown";

        // Create per-connection log file if --log was specified
        string? logPath = _options.LogFile is not null ? GetPerConnectionPath(_options.LogFile, connId, ".txt") : null;
        using var log = new ConnectionLogger(logPath);

        log.WriteLine($"[{Timestamp()}] [{connTag}] New connection from {clientEndpoint}");

        FileStream? dumpStream = null;
        SemaphoreSlim? dumpLock = null;
        TcpClient? serverTcp = null;
        try
        {
            // Create per-connection dump file if --dump was specified
            if (_options.DumpFile is not null)
            {
                string dumpPath = GetPerConnectionPath(_options.DumpFile, connId, ".tdscap");
                dumpStream = new FileStream(dumpPath, FileMode.Create, FileAccess.Write, FileShare.Read);
                dumpLock = new SemaphoreSlim(1, 1);
                log.WriteLine($"[{Timestamp()}] [{connTag}] Dumping to: {dumpPath}");
            }
            if (logPath is not null)
                log.WriteLine($"[{Timestamp()}] [{connTag}] Logging to: {logPath}");

            serverTcp = new TcpClient();
            await serverTcp.ConnectAsync(_options.ServerHost, _options.ServerPort, _cancellationToken);

            using NetworkStream clientStream = clientTcp.GetStream();
            using NetworkStream serverStream = serverTcp.GetStream();

            // Run both forwarding directions concurrently
            Task clientToServer = ForwardPassthroughAsync(clientStream, serverStream, PacketDirection.ClientToServer, connTag, dumpStream, dumpLock, log);
            Task serverToClient = ForwardPassthroughAsync(serverStream, clientStream, PacketDirection.ServerToClient, connTag, dumpStream, dumpLock, log);

            await Task.WhenAny(clientToServer, serverToClient);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.WriteLine($"[{Timestamp()}] [{connTag}] Connection error ({clientEndpoint}): {ex.Message}");
        }
        finally
        {
            serverTcp?.Dispose();
            clientTcp.Dispose();
            dumpStream?.Dispose();
            dumpLock?.Dispose();
            // Flush any per-packet blocks still parked in the ordering queue
            // before emitting the terminal "Connection closed" line.
            log.FlushPending();
            log.WriteLine($"[{Timestamp()}] [{connTag}] Connection closed: {clientEndpoint}");
        }
    }

    private static string GetPerConnectionPath(string basePath, int connId, string defaultExtension)
    {
        string dir = Path.GetDirectoryName(basePath) ?? ".";
        string name = Path.GetFileNameWithoutExtension(basePath);
        string ext = Path.GetExtension(basePath);
        if (string.IsNullOrEmpty(ext))
            ext = defaultExtension;
        return Path.Combine(dir, $"{name}_{connId:D3}{ext}");
    }

    /// <summary>
    /// Pure-proxy forwarding: reads raw chunks from <paramref name="source"/>, writes them
    /// immediately to <paramref name="destination"/>, and performs best-effort TDS packet
    /// reassembly and parsing on the side. Parsing never delays forwarding.
    ///
    /// Each read reserves a sequence number from the shared <see cref="ConnectionLogger"/>
    /// the instant bytes arrive. The arrival timestamp is captured at the same moment
    /// and threaded through both the human-readable log and the binary <c>.tdscap</c>
    /// dump so both reflect true byte-arrival order, not log-write order.
    /// </summary>
    private async Task ForwardPassthroughAsync(NetworkStream source, NetworkStream destination, PacketDirection direction, string connTag, FileStream? dumpStream, SemaphoreSlim? dumpLock, ConnectionLogger log)
    {
        byte[] readBuffer = new byte[65536];
        byte[] reassemblyBuffer = new byte[262144]; // 256 KB for TDS packet reassembly
        int reassemblyLen = 0;
        var assembler = new TdsMessageAssembler();

        try
        {
            while (!_cancellationToken.IsCancellationRequested)
            {
                int bytesRead = await source.ReadAsync(readBuffer.AsMemory(), _cancellationToken);
                if (bytesRead == 0)
                    break;

                // Capture arrival metadata BEFORE forwarding so timestamps and
                // sequence numbers reflect true byte-arrival order. The sequence
                // counter is shared across both directions of this connection.
                DateTime arrivalTime = DateTime.Now;
                int sequence = log.NextSequence();

                // Forward immediately — zero processing delay
                await destination.WriteAsync(readBuffer.AsMemory(0, bytesRead), _cancellationToken);
                await destination.FlushAsync(_cancellationToken);

                // Dump raw chunk to file if requested (uses arrival timestamp)
                if (dumpStream is not null && dumpLock is not null)
                {
                    await dumpLock.WaitAsync(_cancellationToken);
                    try { await WriteDumpEntryAsync(dumpStream, direction, readBuffer.AsMemory(0, bytesRead), arrivalTime); }
                    finally { dumpLock.Release(); }
                }

                // Parse complete TDS packets and accumulate their log lines.
                // Always enqueue (even when empty) so the sequence advances
                // and never blocks the other direction.
                var blockLines = new List<string>(8);
                reassemblyLen = AccumulateAndParseTds(readBuffer, bytesRead, reassemblyBuffer, reassemblyLen, direction, connTag, assembler, arrivalTime, blockLines);
                log.WriteOrdered(sequence, blockLines);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            // Normal on connection close or cancellation
        }
    }

    /// <summary>
    /// Appends raw bytes to <paramref name="reassemblyBuffer"/>, then extracts any
    /// complete TDS packets found and appends their human-readable log lines to
    /// <paramref name="output"/>. Returns the number of leftover bytes still in the
    /// reassembly buffer (partial packet waiting for more data). All header lines
    /// use <paramref name="arrivalTime"/> so timestamps reflect when bytes arrived
    /// at the proxy, not when the parser happened to flush them.
    /// </summary>
    private int AccumulateAndParseTds(byte[] data, int dataLength, byte[] reassemblyBuffer, int reassemblyLen, PacketDirection direction, string connTag, TdsMessageAssembler assembler, DateTime arrivalTime, List<string> output)
    {
        // Append new data to the reassembly buffer
        if (reassemblyLen + dataLength > reassemblyBuffer.Length)
        {
            // Overflow — discard buffer and reset (should not happen with well-framed TDS)
            output.Add($"  [{connTag}] [WARN] Reassembly buffer overflow, resetting ({direction})");
            reassemblyLen = 0;
        }
        Array.Copy(data, 0, reassemblyBuffer, reassemblyLen, dataLength);
        reassemblyLen += dataLength;

        // Extract complete TDS packets
        int consumed = 0;
        while (consumed + TdsPacketHeader.HeaderSize <= reassemblyLen)
        {
            var header = TdsPacketHeader.TryParse(reassemblyBuffer.AsSpan(consumed, TdsPacketHeader.HeaderSize));
            if (header is null)
            {
                // Cannot parse header at all — reset
                return 0;
            }

            // Validate the header looks like a legitimate TDS packet
            if (!IsKnownTdsType(header.Type) || header.Length < TdsPacketHeader.HeaderSize || header.Length > 65535)
            {
                string dirLabel = direction == PacketDirection.ClientToServer ? "CLIENT --> SERVER" : "SERVER --> CLIENT";
                // Detect TLS ApplicationData (0x17) — this is the encrypted Login7/SSPI payload
                if (header.Type == 0x17)
                    output.Add($"[{Timestamp(arrivalTime)}] [{connTag}] {dirLabel} | TLS ApplicationData (encrypted Login7/SSPI) — {reassemblyLen - consumed} bytes");
                else
                    output.Add($"[{Timestamp(arrivalTime)}] [{connTag}] {dirLabel} | [PARSE] Unrecognized data (type=0x{header.Type:X2}, len={header.Length}), skipping until resync");
                return 0;
            }

            int totalLength = header.Length;
            if (consumed + totalLength > reassemblyLen)
                break; // Incomplete packet — wait for more data

            // Complete TDS packet found — emit header + parsed body lines into
            // the shared output buffer. The whole buffer is flushed atomically
            // by the caller via WriteOrdered(sequence, output).
            string dir = direction == PacketDirection.ClientToServer ? "CLIENT --> SERVER" : "SERVER --> CLIENT";
            output.Add($"[{Timestamp(arrivalTime)}] [{connTag}] {dir} | {header}");

            int payloadLength = totalLength - TdsPacketHeader.HeaderSize;
            if (payloadLength > 0)
            {
                try
                {
                    foreach (string line in assembler.ProcessPacket(header, reassemblyBuffer, consumed + TdsPacketHeader.HeaderSize, payloadLength))
                        output.Add($"  [{connTag}] {line}");
                }
                catch
                {
                    // Best-effort parsing — swallow errors without affecting the proxy
                }
            }

            consumed += totalLength;
        }

        // Compact: shift unconsumed bytes to front of buffer
        int remaining = reassemblyLen - consumed;
        if (consumed > 0 && remaining > 0)
            Buffer.BlockCopy(reassemblyBuffer, consumed, reassemblyBuffer, 0, remaining);

        return remaining;
    }

    private static bool IsKnownTdsType(byte type) =>
        type is >= 0x01 and <= 0x12;

    private static void WriteHexDump(byte[] data, int offset, int length, ConnectionLogger log)
    {
        const int bytesPerLine = 16;
        for (int i = 0; i < length; i += bytesPerLine)
        {
            int lineLen = Math.Min(bytesPerLine, length - i);
            string hex = string.Join(" ", data.Skip(offset + i).Take(lineLen).Select(b => $"{b:X2}"));
            string ascii = new string(data.Skip(offset + i).Take(lineLen).Select(b => b >= 32 && b < 127 ? (char)b : '.').ToArray());
            log.WriteLine($"    {i:X4}  {hex,-47}  {ascii}");
        }
    }

    private static async Task WriteDumpEntryAsync(FileStream dumpStream, PacketDirection direction, ReadOnlyMemory<byte> packet, DateTime arrivalTime)
    {
        // Format: [8-byte Unix timestamp ms big-endian] [1-byte direction: 0=C->S, 1=S->C] [4-byte length big-endian] [raw bytes]
        // Timestamp reflects when bytes arrived at the proxy, not when the dump writer
        // finally got the lock. Cross-direction ordering by timestamp is therefore reliable.
        long timestamp = new DateTimeOffset(arrivalTime).ToUnixTimeMilliseconds();
        byte[] meta = new byte[13];
        for (int i = 7; i >= 0; i--) { meta[i] = (byte)(timestamp & 0xFF); timestamp >>= 8; }
        meta[8] = direction == PacketDirection.ClientToServer ? (byte)0 : (byte)1;
        int len = packet.Length;
        meta[9] = (byte)((len >> 24) & 0xFF);
        meta[10] = (byte)((len >> 16) & 0xFF);
        meta[11] = (byte)((len >> 8) & 0xFF);
        meta[12] = (byte)(len & 0xFF);
        await dumpStream.WriteAsync(meta);
        await dumpStream.WriteAsync(packet);
        await dumpStream.FlushAsync();
    }

    private static string Timestamp() =>
        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff");

    private static string Timestamp(DateTime dt) =>
        dt.ToString("yyyy-MM-dd HH:mm:ss.fff");
}
