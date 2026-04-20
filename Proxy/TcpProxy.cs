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
    public bool Passthrough { get; init; }
}

/// <summary>
/// Writes lines to both the console and an optional per-connection text log file.
/// Thread-safe for concurrent C→S / S→C writers via internal lock.
/// </summary>
sealed class ConnectionLogger : IDisposable
{
    private readonly StreamWriter? _writer;
    private readonly object _lock = new();

    public ConnectionLogger(string? logPath)
    {
        if (logPath is not null)
            _writer = new StreamWriter(logPath, append: false, encoding: System.Text.Encoding.UTF8) { AutoFlush = true };
    }

    public void WriteLine(string line)
    {
        Console.WriteLine(line);
        if (_writer is not null)
            lock (_lock) { _writer.WriteLine(line); }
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
        Console.WriteLine($"[INFO] Mode: {(_options.Passthrough ? "passthrough (raw forwarding with best-effort parsing)" : "inspect (TDS-aware forwarding)")}");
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
        string? logPath = _options.LogFile is not null ? GetPerConnectionPath(_options.LogFile, connId) : null;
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
                string dumpPath = GetPerConnectionPath(_options.DumpFile, connId);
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
            Task clientToServer, serverToClient;
            if (_options.Passthrough)
            {
                clientToServer = ForwardPassthroughAsync(clientStream, serverStream, PacketDirection.ClientToServer, connTag, dumpStream, dumpLock, log);
                serverToClient = ForwardPassthroughAsync(serverStream, clientStream, PacketDirection.ServerToClient, connTag, dumpStream, dumpLock, log);
            }
            else
            {
                clientToServer = ForwardAsync(clientStream, serverStream, PacketDirection.ClientToServer, connTag, dumpStream, dumpLock, log);
                serverToClient = ForwardAsync(serverStream, clientStream, PacketDirection.ServerToClient, connTag, dumpStream, dumpLock, log);
            }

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
            log.WriteLine($"[{Timestamp()}] [{connTag}] Connection closed: {clientEndpoint}");
        }
    }

    private static string GetPerConnectionPath(string basePath, int connId)
    {
        string dir = Path.GetDirectoryName(basePath) ?? ".";
        string name = Path.GetFileNameWithoutExtension(basePath);
        string ext = Path.GetExtension(basePath);
        return Path.Combine(dir, $"{name}_{connId:D3}{ext}");
    }

    private async Task ForwardAsync(NetworkStream source, NetworkStream destination, PacketDirection direction, string connTag, FileStream? dumpStream, SemaphoreSlim? dumpLock, ConnectionLogger log)
    {
        // Buffer large enough for a maximum-size TDS packet (65535 bytes)
        byte[] buffer = new byte[65535];
        var assembler = new TdsMessageAssembler();
        try
        {
            while (!_cancellationToken.IsCancellationRequested)
            {
                // Read at least the 8-byte TDS header first
                int headerRead = await ReadExactAsync(source, buffer, 0, TdsPacketHeader.HeaderSize, _cancellationToken);
                if (headerRead == 0)
                    break; // Connection closed

                TdsPacketHeader? header = TdsPacketHeader.TryParse(buffer.AsSpan(0, headerRead));
                if (header is null)
                    break;

                int totalLength = header.Length;
                int payloadLength = totalLength - TdsPacketHeader.HeaderSize;

                // Read the remainder of the packet (payload)
                if (payloadLength > 0)
                {
                    if (payloadLength > buffer.Length - TdsPacketHeader.HeaderSize)
                    {
                        // Resize buffer if needed and copy the already-read header bytes
                        byte[] newBuffer = new byte[totalLength];
                        Array.Copy(buffer, 0, newBuffer, 0, TdsPacketHeader.HeaderSize);
                        buffer = newBuffer;
                    }
                    int read = await ReadExactAsync(source, buffer, TdsPacketHeader.HeaderSize, payloadLength, _cancellationToken);
                    if (read < payloadLength)
                        break; // Truncated packet / connection closed
                }

                string dirLabel = direction == PacketDirection.ClientToServer ? "CLIENT --> SERVER" : "SERVER --> CLIENT";
                log.WriteLine($"[{Timestamp()}] [{connTag}] {dirLabel} | {header}");

                // Deep-inspect payload via message assembler (handles multi-packet messages)
                if (payloadLength > 0)
                {
                    foreach (string line in assembler.ProcessPacket(header, buffer, TdsPacketHeader.HeaderSize, payloadLength))
                        log.WriteLine($"  [{connTag}] {line}");
                }

                // Hex dump (only with --hex)
                if (_options.HexDump && payloadLength > 0)
                {
                    log.WriteLine($"  [{connTag}] Hex dump:");
                    WriteHexDump(buffer, TdsPacketHeader.HeaderSize, payloadLength, log);
                }

                // Dump raw packet to file if requested
                if (dumpStream is not null && dumpLock is not null)
                {
                    await dumpLock.WaitAsync(_cancellationToken);
                    try { await WriteDumpEntryAsync(dumpStream, direction, buffer.AsMemory(0, totalLength)); }
                    finally { dumpLock.Release(); }
                }

                // Forward to the other side
                await destination.WriteAsync(buffer.AsMemory(0, totalLength), _cancellationToken);
                await destination.FlushAsync(_cancellationToken);
            }
        }
        catch (Exception ex) when (ex is IOException || ex is SocketException || ex is OperationCanceledException)
        {
            // Normal on connection close or cancellation
        }
    }

    /// <summary>
    /// Pure-proxy forwarding: reads raw chunks from <paramref name="source"/>, writes them
    /// immediately to <paramref name="destination"/>, and performs best-effort TDS packet
    /// reassembly and parsing on the side. Parsing never delays forwarding.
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

                // Forward immediately — zero processing delay
                await destination.WriteAsync(readBuffer.AsMemory(0, bytesRead), _cancellationToken);
                await destination.FlushAsync(_cancellationToken);

                // Dump raw chunk to file if requested
                if (dumpStream is not null && dumpLock is not null)
                {
                    await dumpLock.WaitAsync(_cancellationToken);
                    try { await WriteDumpEntryAsync(dumpStream, direction, readBuffer.AsMemory(0, bytesRead)); }
                    finally { dumpLock.Release(); }
                }

                // Best-effort: accumulate bytes and try to parse complete TDS packets
                reassemblyLen = AccumulateAndParseTds(readBuffer, bytesRead, reassemblyBuffer, reassemblyLen, direction, connTag, assembler, log);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            // Normal on connection close or cancellation
        }
    }

    /// <summary>
    /// Appends raw bytes to <paramref name="reassemblyBuffer"/>, then extracts and logs
    /// any complete TDS packets found. Returns the number of leftover bytes still in the
    /// reassembly buffer (partial packet waiting for more data).
    /// </summary>
    private int AccumulateAndParseTds(byte[] data, int dataLength, byte[] reassemblyBuffer, int reassemblyLen, PacketDirection direction, string connTag, TdsMessageAssembler assembler, ConnectionLogger log)
    {
        // Append new data to the reassembly buffer
        if (reassemblyLen + dataLength > reassemblyBuffer.Length)
        {
            // Overflow — discard buffer and reset (should not happen with well-framed TDS)
            log.WriteLine($"  [{connTag}] [WARN] Reassembly buffer overflow, resetting ({direction})");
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
                    log.WriteLine($"[{Timestamp()}] [{connTag}] {dirLabel} | TLS ApplicationData (encrypted Login7/SSPI) — {reassemblyLen - consumed} bytes");
                else
                    log.WriteLine($"[{Timestamp()}] [{connTag}] {dirLabel} | [PARSE] Unrecognized data (type=0x{header.Type:X2}, len={header.Length}), skipping until resync");
                return 0;
            }

            int totalLength = header.Length;
            if (consumed + totalLength > reassemblyLen)
                break; // Incomplete packet — wait for more data

            // Complete TDS packet found — log it
            string dir = direction == PacketDirection.ClientToServer ? "CLIENT --> SERVER" : "SERVER --> CLIENT";
            log.WriteLine($"[{Timestamp()}] [{connTag}] {dir} | {header}");

            int payloadLength = totalLength - TdsPacketHeader.HeaderSize;
            if (payloadLength > 0)
            {
                try
                {
                    foreach (string line in assembler.ProcessPacket(header, reassemblyBuffer, consumed + TdsPacketHeader.HeaderSize, payloadLength))
                        log.WriteLine($"  [{connTag}] {line}");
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

    private static async Task WriteDumpEntryAsync(FileStream dumpStream, PacketDirection direction, ReadOnlyMemory<byte> packet)
    {
        // Format: [8-byte Unix timestamp ms big-endian] [1-byte direction: 0=C->S, 1=S->C] [4-byte length big-endian] [raw bytes]
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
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

    /// <summary>
    /// Reads exactly <paramref name="count"/> bytes into <paramref name="buffer"/> starting at <paramref name="offset"/>.
    /// Returns the number of bytes read (0 on clean close, &lt;count on EOF).
    /// </summary>
    private static async Task<int> ReadExactAsync(NetworkStream stream, byte[] buffer, int offset, int count, CancellationToken ct)
    {
        int totalRead = 0;
        while (totalRead < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset + totalRead, count - totalRead), ct);
            if (read == 0)
                break;
            totalRead += read;
        }
        return totalRead;
    }

    private static string Timestamp() =>
        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff");
}
