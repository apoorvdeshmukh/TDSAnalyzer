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
    public string? DumpFile { get; init; }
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
    private FileStream? _dumpStream;

    public TdsProxy(ProxyOptions options, CancellationToken cancellationToken)
    {
        _options = options;
        _cancellationToken = cancellationToken;
    }

    public async Task RunAsync()
    {
        if (_options.DumpFile is not null)
        {
            _dumpStream = new FileStream(_options.DumpFile, FileMode.Create, FileAccess.Write, FileShare.Read);
            Console.WriteLine($"[INFO] Dumping raw packets to: {_options.DumpFile}");
        }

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

                // Handle each connection on a background task
                _ = Task.Run(() => HandleConnectionAsync(client), _cancellationToken);
            }
        }
        finally
        {
            _listener.Stop();
            _dumpStream?.Dispose();
            Console.WriteLine("[INFO] Proxy stopped.");
        }
    }

    private async Task HandleConnectionAsync(TcpClient clientTcp)
    {
        string clientEndpoint = clientTcp.Client.RemoteEndPoint?.ToString() ?? "unknown";
        Console.WriteLine($"[{Timestamp()}] New connection from {clientEndpoint}");

        TcpClient? serverTcp = null;
        try
        {
            serverTcp = new TcpClient();
            await serverTcp.ConnectAsync(_options.ServerHost, _options.ServerPort, _cancellationToken);

            using NetworkStream clientStream = clientTcp.GetStream();
            using NetworkStream serverStream = serverTcp.GetStream();

            // Run both forwarding directions concurrently
            Task clientToServer = ForwardAsync(clientStream, serverStream, PacketDirection.ClientToServer);
            Task serverToClient = ForwardAsync(serverStream, clientStream, PacketDirection.ServerToClient);

            await Task.WhenAny(clientToServer, serverToClient);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.WriteLine($"[{Timestamp()}] Connection error ({clientEndpoint}): {ex.Message}");
        }
        finally
        {
            serverTcp?.Dispose();
            clientTcp.Dispose();
            Console.WriteLine($"[{Timestamp()}] Connection closed: {clientEndpoint}");
        }
    }

    private async Task ForwardAsync(NetworkStream source, NetworkStream destination, PacketDirection direction)
    {
        // Buffer large enough for a maximum-size TDS packet (65535 bytes)
        byte[] buffer = new byte[65535];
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

                string dirLabel = direction == PacketDirection.ClientToServer ? "CLIENT → SERVER" : "SERVER → CLIENT";
                Console.WriteLine($"[{Timestamp()}] {dirLabel} | {header}");

                // Deep-inspect payload
                if (payloadLength > 0)
                {
                    LogPayload(header, buffer, TdsPacketHeader.HeaderSize, payloadLength, direction);
                }

                // Dump raw packet to file if requested
                if (_dumpStream is not null)
                {
                    await WriteDumpEntryAsync(_dumpStream, direction, buffer.AsMemory(0, totalLength));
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

    private void LogPayload(TdsPacketHeader header, byte[] buffer, int offset, int length, PacketDirection direction)
    {
        // SQL Batch: extract SQL text
        if (header.Type == (byte)TdsPacketType.SqlBatch)
        {
            string? sql = TdsTokenParser.ExtractSqlBatchText(buffer, offset, length);
            if (sql is not null)
                Console.WriteLine($"  SQL: {sql}");
        }

        // Tabular Result: parse tokens
        if (header.Type == (byte)TdsPacketType.TabularResult)
        {
            foreach (string tokenDesc in TdsTokenParser.ParseTabularResult(buffer, offset, length))
                Console.WriteLine(tokenDesc);
        }

        // PreLogin: parse options
        if (header.Type == (byte)TdsPacketType.PreLogin)
        {
            foreach (string optDesc in TdsTokenParser.ParsePreLogin(buffer, offset, length))
                Console.WriteLine(optDesc);
        }

        // RPC Request: show a brief summary
        if (header.Type == (byte)TdsPacketType.RpcRequest)
        {
            Console.WriteLine($"  RPC Request payload: {length} bytes");
        }

        // Attention: no payload data expected
        if (header.Type == (byte)TdsPacketType.Attention)
        {
            Console.WriteLine("  Attention signal (cancel request)");
        }

        // Bulk Load: show payload size
        if (header.Type == (byte)TdsPacketType.BulkLoad)
        {
            Console.WriteLine($"  Bulk Load payload: {length} bytes");
        }

        // Transaction Manager Request: show payload size
        if (header.Type == (byte)TdsPacketType.TransactionManagerRequest)
        {
            Console.WriteLine($"  Transaction Manager Request payload: {length} bytes");
        }

        // Login7: show payload size
        if (header.Type == (byte)TdsPacketType.Login7)
        {
            Console.WriteLine($"  Login7 payload: {length} bytes");
        }

        // SSPI: show payload size
        if (header.Type == (byte)TdsPacketType.Sspi)
        {
            Console.WriteLine($"  SSPI payload: {length} bytes");
        }

        // Federated Auth Token: show payload size
        if (header.Type == (byte)TdsPacketType.FederatedAuthToken)
        {
            Console.WriteLine($"  Federated Auth Token payload: {length} bytes");
        }

        // Verbose hex dump
        if (_options.Verbose)
        {
            Console.WriteLine("  Hex dump:");
            WriteHexDump(buffer, offset, length);
        }
    }

    private static void WriteHexDump(byte[] data, int offset, int length)
    {
        const int bytesPerLine = 16;
        for (int i = 0; i < length; i += bytesPerLine)
        {
            int lineLen = Math.Min(bytesPerLine, length - i);
            string hex = string.Join(" ", data.Skip(offset + i).Take(lineLen).Select(b => $"{b:X2}"));
            string ascii = new string(data.Skip(offset + i).Take(lineLen).Select(b => b >= 32 && b < 127 ? (char)b : '.').ToArray());
            Console.WriteLine($"    {i:X4}  {hex,-47}  {ascii}");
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
        DateTime.Now.ToString("HH:mm:ss.fff");
}
