using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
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

    /// <summary>Terminate TLS from the client and open a separate TLS session to SQL Server.</summary>
    public bool TlsIntercept { get; init; }

    /// <summary>PKCS#12 or PEM certificate presented to clients; a self-signed certificate is generated when null.</summary>
    public string? TlsCertFile { get; init; }

    /// <summary>PEM private key for a PEM <see cref="TlsCertFile"/> (optional when the key is in the same file).</summary>
    public string? TlsKeyFile { get; init; }
    public string? TlsCertPassword { get; init; }

    /// <summary>Where to write the proxy certificate (.pfx/.p12 = with private key, otherwise public PEM).</summary>
    public string? TlsExportCertFile { get; init; }

    /// <summary>SQL Server public certificate to pin; any server certificate is accepted when no pin is given.</summary>
    public string? ServerCertFile { get; init; }

    /// <summary>SHA-256 hash of the SQL Server certificate to pin (hex), as an alternative to <see cref="ServerCertFile"/>.</summary>
    public string? ServerCertSha256 { get; init; }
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
    private static readonly SslApplicationProtocol Tds80Alpn = new("tds/8.0");

    private readonly ProxyOptions _options;
    private TcpListener? _listener;
    private readonly CancellationToken _cancellationToken;
    private int _connectionCounter;
    private X509Certificate2? _proxyCert;
    private byte[]? _pinnedServerSha256;

    /// <summary>Per-connection state shared by every forwarding phase.</summary>
    private sealed record ConnectionContext(string ConnTag, FileStream? DumpStream, SemaphoreSlim? DumpLock, ConnectionLogger Log);

    /// <summary>Per-direction parsing state; survives switches between raw and TLS streams.</summary>
    private sealed class DirectionState
    {
        public readonly byte[] ReadBuffer = new byte[65536];
        public readonly byte[] ReassemblyBuffer = new byte[262144]; // 256 KB for TDS packet reassembly
        public int ReassemblyLen;
        public readonly TdsMessageAssembler Assembler = new();

        // Tracks TDS packet boundaries of bytes written to a TLS stream (see WritePacketAlignedAsync).
        public int WritePacketPos;
        public int WritePacketLen;
        public bool WriteUnframed;
    }

    /// <summary>Called per complete TDS packet; return true to stop forwarding after the current read.</summary>
    private delegate bool PacketObserver(TdsPacketHeader header, byte[] buffer, int payloadOffset, int payloadLength);

    private enum EncryptionMode { None, LoginOnly, Full }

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

        if (_options.TlsIntercept)
        {
            _proxyCert = TlsSupport.LoadOrCreateProxyCertificate(_options.TlsCertFile, _options.TlsKeyFile, _options.TlsCertPassword, _options.ServerHost, out bool generated);
            Console.WriteLine($"[INFO] TLS interception enabled. Client-facing certificate: {(generated ? "generated self-signed" : _options.TlsCertFile)} ({_proxyCert.Subject}, SHA-256 {TlsSupport.Sha256Thumbprint(_proxyCert)})");
            if (_options.TlsExportCertFile is not null)
            {
                TlsSupport.ExportProxyCertificate(_proxyCert, _options.TlsExportCertFile, _options.TlsCertPassword);
                Console.WriteLine($"[INFO] Proxy certificate written to {_options.TlsExportCertFile}");
            }
            if (_options.ServerCertFile is not null)
            {
                using var pinnedCert = TlsSupport.LoadServerCertificate(_options.ServerCertFile);
                _pinnedServerSha256 = TlsSupport.Sha256Hash(pinnedCert);
                Console.WriteLine($"[INFO] Pinning SQL Server certificate: {pinnedCert.Subject} (SHA-256 {Convert.ToHexString(_pinnedServerSha256)})");
            }
            else if (_options.ServerCertSha256 is not null)
            {
                if (!TlsSupport.TryParseSha256(_options.ServerCertSha256, out byte[] pin))
                    throw new InvalidOperationException("--server-cert-sha256 must be 64 hex digits (separators ':', '-' and spaces are allowed).");
                _pinnedServerSha256 = pin;
                Console.WriteLine($"[INFO] Pinning SQL Server certificate by SHA-256 {Convert.ToHexString(pin)}");
            }
            else
            {
                Console.WriteLine("[WARN] No --server-cert or --server-cert-sha256 given: any SQL Server certificate will be accepted.");
            }
            Console.WriteLine("[WARN] Logs and dump files will contain decrypted traffic, including credentials in Login7 packets.");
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

                int connId = Interlocked.Increment(ref _connectionCounter);
                // Handle each connection on a background task
                _ = Task.Run(() => HandleConnectionAsync(client, connId), _cancellationToken);
            }
        }
        finally
        {
            _listener.Stop();
            _proxyCert?.Dispose();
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

            var ctx = new ConnectionContext(connTag, dumpStream, dumpLock, log);
            var clientToServerState = new DirectionState();
            var serverToClientState = new DirectionState();

            if (_options.TlsIntercept)
                await RunTlsInterceptAsync(clientTcp, clientStream, serverStream, ctx, clientToServerState, serverToClientState);
            else
                await RunBidirectionalAsync(clientStream, serverStream, ctx, clientToServerState, serverToClientState);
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

    private async Task RunBidirectionalAsync(Stream clientSide, Stream serverSide, ConnectionContext ctx, DirectionState clientToServerState, DirectionState serverToClientState)
    {
        // Cancel only the other direction's pending read after one side ends. Any chunk
        // already read must finish forwarding and enqueue its ordered log block before teardown.
        using var readCancellation = CancellationTokenSource.CreateLinkedTokenSource(_cancellationToken);
        Task clientToServer = ForwardAsync(clientSide, serverSide, PacketDirection.ClientToServer, ctx,
            clientToServerState, null, readCancellation.Token);
        Task serverToClient = ForwardAsync(serverSide, clientSide, PacketDirection.ServerToClient, ctx,
            serverToClientState, null, readCancellation.Token);

        await Task.WhenAny(clientToServer, serverToClient);
        readCancellation.Cancel();
        await Task.WhenAll(clientToServer, serverToClient);
    }

    private static void LogTls(ConnectionContext ctx, string message) =>
        ctx.Log.WriteLine($"[{Timestamp()}] [{ctx.ConnTag}] [TLS] {message}");

    private static void DisposeQuietly(IDisposable? disposable)
    {
        try { disposable?.Dispose(); }
        catch { /* best effort during teardown */ }
    }

    /// <summary>
    /// TLS interception. The proxy terminates the client's TLS session with its own certificate
    /// and opens a separate TLS session to SQL Server, so everything between the two is
    /// plaintext TDS that the normal forwarding/parsing/dump path can see.
    ///
    /// TDS 7.x: PreLogin is exchanged in the clear, then the TLS handshake runs inside TDS
    /// packets (<see cref="TdsHandshakeStream"/>). The server's PreLogin ENCRYPTION option
    /// decides what follows: ON/REQ = every packet is TLS-protected, OFF = only the Login7
    /// packet is, NOT_SUP = no TLS at all.
    /// TDS 8.0 (Encrypt=Strict): the client opens with a raw TLS ClientHello.
    /// </summary>
    private async Task RunTlsInterceptAsync(TcpClient clientTcp, NetworkStream clientStream, NetworkStream serverStream, ConnectionContext ctx, DirectionState c2s, DirectionState s2c)
    {
        byte[] first = new byte[1];
        int peeked = await clientTcp.Client.ReceiveAsync(first, SocketFlags.Peek, _cancellationToken);
        if (peeked == 0)
            return;

        if (first[0] == 0x16)
        {
            LogTls(ctx, "Client opened with a TLS ClientHello (TDS 8.0 / Encrypt=Strict)");
            var strict = await TryEstablishTlsAsync(clientStream, serverStream, ctx, SslProtocols.None, useAlpn: true);
            if (strict is null)
                return;
            try { await RunBidirectionalAsync(strict.Value.Client, strict.Value.Server, ctx, c2s, s2c); }
            finally { DisposeQuietly(strict.Value.Client); DisposeQuietly(strict.Value.Server); }
            return;
        }

        if (first[0] != 0x12)
        {
            LogTls(ctx, $"First client byte is 0x{first[0]:X2}, not a PreLogin packet; forwarding without TLS interception");
            await RunBidirectionalAsync(clientStream, serverStream, ctx, c2s, s2c);
            return;
        }

        // Phase A: PreLogin request and response travel in the clear and are logged normally.
        bool haveEncryption = false;
        byte encryption = 0;
        byte serverPreLoginType = 0x04;

        if (!await ForwardAsync(clientStream, serverStream, PacketDirection.ClientToServer, ctx, c2s,
                (h, _, _, _) => h.Type == 0x12 && h.IsEndOfMessage))
            return;

        if (!await ForwardAsync(serverStream, clientStream, PacketDirection.ServerToClient, ctx, s2c,
                (h, buf, off, len) =>
                {
                    if (!haveEncryption && TdsTokenParser.TryGetPreLoginEncryption(buf, off, len, out encryption))
                    {
                        haveEncryption = true;
                        serverPreLoginType = h.Type;
                    }
                    return h.IsEndOfMessage;
                }))
            return;

        EncryptionMode mode = !haveEncryption
            ? EncryptionMode.None
            : (encryption & 0x03) switch { 1 or 3 => EncryptionMode.Full, 0 => EncryptionMode.LoginOnly, _ => EncryptionMode.None };

        if (mode == EncryptionMode.None)
        {
            LogTls(ctx, "Server did not negotiate TLS in PreLogin (ENCRYPT_NOT_SUP); forwarding plaintext");
            await RunBidirectionalAsync(clientStream, serverStream, ctx, c2s, s2c);
            return;
        }

        LogTls(ctx, $"Server PreLogin ENCRYPTION = 0x{encryption:X2}: " +
            (mode == EncryptionMode.Full ? "TLS protects the whole session" : "TLS protects only the Login7 packet, the rest is plaintext"));

        // Phase B: TLS handshakes, wrapped in TDS packets. The server leg goes first.
        var serverWrap = new TdsHandshakeStream(serverStream, 0x12);
        var clientWrap = new TdsHandshakeStream(clientStream, serverPreLoginType);
        var session = await TryEstablishTlsAsync(clientWrap, serverWrap, ctx, SslProtocols.Tls12, useAlpn: false);
        if (session is null)
            return;
        SslStream clientTls = session.Value.Client;
        SslStream serverTls = session.Value.Server;
        serverWrap.FinishHandshake();
        clientWrap.FinishHandshake();

        // Phase C: decrypted forwarding.
        try
        {
            if (mode == EncryptionMode.Full)
            {
                await RunBidirectionalAsync(clientTls, serverTls, ctx, c2s, s2c);
                return;
            }

            bool loginForwarded = await ForwardAsync(clientTls, serverTls, PacketDirection.ClientToServer, ctx, c2s,
                (h, _, _, _) => h.Type == 0x10 && h.IsEndOfMessage);

            // Drop the TLS layers without letting a close_notify reach the now-plaintext sockets.
            clientWrap.Abandon();
            serverWrap.Abandon();
            DisposeQuietly(clientTls);
            DisposeQuietly(serverTls);
            if (!loginForwarded)
                return;

            LogTls(ctx, "Login7 forwarded; encryption ends after login, continuing in plaintext");
            await RunBidirectionalAsync(clientStream, serverStream, ctx, c2s, s2c);
        }
        finally
        {
            clientWrap.Abandon();
            serverWrap.Abandon();
            DisposeQuietly(clientTls);
            DisposeQuietly(serverTls);
        }
    }

    /// <summary>
    /// Completes the SQL Server leg (proxy as TLS client) and then the client leg (proxy as
    /// TLS server). Returns null after logging when either handshake fails.
    /// </summary>
    private async Task<(SslStream Client, SslStream Server)?> TryEstablishTlsAsync(Stream clientTransport, Stream serverTransport, ConnectionContext ctx, SslProtocols protocols, bool useAlpn)
    {
        SslStream? serverTls = null;
        SslStream? clientTls = null;
        // SslStream disposes the certificate after validation, so keep only strings.
        string? serverCertDescription = null;
        bool pinMismatch = false;
        try
        {
            serverTls = new SslStream(serverTransport, leaveInnerStreamOpen: true);
            await serverTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = _options.ServerHost,
                EnabledSslProtocols = protocols,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = useAlpn ? new List<SslApplicationProtocol> { Tds80Alpn } : null,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    if (cert is null)
                        return false;
                    serverCertDescription = $"{cert.Subject} (SHA-256 {TlsSupport.Sha256Thumbprint(cert)})";
                    pinMismatch = _pinnedServerSha256 is not null && !TlsSupport.MatchesPinned(cert, _pinnedServerSha256);
                    return !pinMismatch;
                }
            }, _cancellationToken);

            LogTls(ctx, $"SQL Server leg: {serverTls.SslProtocol} {serverTls.NegotiatedCipherSuite}; server certificate {serverCertDescription}, " +
                (_pinnedServerSha256 is null ? "not pinned" : "matches pinned certificate"));

            clientTls = new SslStream(clientTransport, leaveInnerStreamOpen: true);
            await clientTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = _proxyCert,
                EnabledSslProtocols = protocols,
                ClientCertificateRequired = false,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = useAlpn ? new List<SslApplicationProtocol> { Tds80Alpn } : null
            }, _cancellationToken);

            LogTls(ctx, $"Client leg: {clientTls.SslProtocol} {clientTls.NegotiatedCipherSuite}; presented proxy certificate {_proxyCert!.Subject} (SHA-256 {TlsSupport.Sha256Thumbprint(_proxyCert)})");
            return (clientTls, serverTls);
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException)
        {
            DisposeQuietly(clientTls);
            DisposeQuietly(serverTls);

            string detail = ex.InnerException is null ? ex.Message : $"{ex.Message} ({ex.InnerException.Message})";
            if (clientTls is null)
            {
                LogTls(ctx, $"SQL Server leg failed: {detail}");
                if (pinMismatch)
                    LogTls(ctx, $"Server presented certificate {serverCertDescription} which does not match the pinned SQL Server certificate (--server-cert / --server-cert-sha256); closing connection");
            }
            else
            {
                LogTls(ctx, $"Client leg failed: {detail}");
                LogTls(ctx, useAlpn
                    ? "Hint: the client may have rejected the proxy certificate. Strict mode (Encrypt=Strict) ignores TrustServerCertificate: give the client the proxy certificate (--tls-export-cert proxy.pem, then ServerCertificate=proxy.pem in Microsoft.Data.SqlClient), or pass --tls-cert with a certificate the client trusts."
                    : "Hint: the client may have rejected the proxy certificate. Connect with TrustServerCertificate=true, or pass --tls-cert with a certificate the client trusts.");
            }
            return null;
        }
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
    ///
    /// The streams are plaintext TDS: raw sockets, or SslStreams when TLS is intercepted
    /// (so logs and dumps always hold decrypted TDS). When <paramref name="observer"/>
    /// returns true the loop ends after the current chunk and the method returns true;
    /// it returns false when the connection ends or is cancelled. Parsing state lives
    /// in <paramref name="state"/> so a later call can continue the same stream.
    /// </summary>
    private async Task<bool> ForwardAsync(Stream source, Stream destination, PacketDirection direction, ConnectionContext ctx, DirectionState state, PacketObserver? observer, CancellationToken? readCancellationToken = null)
    {
        byte[] readBuffer = state.ReadBuffer;
        FileStream? dumpStream = ctx.DumpStream;
        SemaphoreSlim? dumpLock = ctx.DumpLock;
        ConnectionLogger log = ctx.Log;
        CancellationToken readToken = readCancellationToken ?? _cancellationToken;

        try
        {
            while (!_cancellationToken.IsCancellationRequested)
            {
                int bytesRead = await source.ReadAsync(readBuffer.AsMemory(), readToken);
                if (bytesRead == 0)
                    break;

                // Capture arrival metadata BEFORE forwarding so timestamps and
                // sequence numbers reflect true byte-arrival order. The sequence
                // counter is shared across both directions of this connection.
                DateTime arrivalTime = DateTime.Now;
                int sequence = log.NextSequence();

                // Forward immediately — zero processing delay
                if (destination is SslStream)
                    await WritePacketAlignedAsync(destination, state, readBuffer.AsMemory(0, bytesRead), _cancellationToken);
                else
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
                bool stop = AccumulateAndParseTds(state, bytesRead, direction, ctx.ConnTag, arrivalTime, blockLines, observer);
                log.WriteOrdered(sequence, blockLines);
                if (stop)
                    return true;
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // Normal on connection close or cancellation
        }
        return false;
    }

    /// <summary>
    /// Writes <paramref name="chunk"/> to a TLS stream with one <c>Write</c> (one TLS record) per
    /// TDS packet. SslStream coalesces several received records into a single read, and clients
    /// such as SNI reject a TLS record that holds more than one TDS packet, whereas SQL Server
    /// always emits one packet per record. A chunk ending mid-packet is written as-is and the
    /// remainder follows with the next chunk. Malformed headers disable alignment.
    /// </summary>
    private static async Task WritePacketAlignedAsync(Stream destination, DirectionState state, ReadOnlyMemory<byte> chunk, CancellationToken ct)
    {
        if (state.WriteUnframed)
        {
            await destination.WriteAsync(chunk, ct);
            return;
        }

        int start = 0;
        int pos = 0;
        while (pos < chunk.Length)
        {
            if (state.WritePacketPos < 4)
            {
                byte b = chunk.Span[pos];
                if (state.WritePacketPos == 2)
                    state.WritePacketLen = b << 8;
                else if (state.WritePacketPos == 3)
                {
                    state.WritePacketLen |= b;
                    if (state.WritePacketLen < 8)
                    {
                        state.WriteUnframed = true;
                        await destination.WriteAsync(chunk.Slice(start), ct);
                        return;
                    }
                }
                state.WritePacketPos++;
                pos++;
                continue;
            }

            int take = Math.Min(state.WritePacketLen - state.WritePacketPos, chunk.Length - pos);
            pos += take;
            state.WritePacketPos += take;
            if (state.WritePacketPos >= state.WritePacketLen)
            {
                await destination.WriteAsync(chunk.Slice(start, pos - start), ct);
                start = pos;
                state.WritePacketPos = 0;
            }
        }

        if (start < chunk.Length)
            await destination.WriteAsync(chunk.Slice(start), ct);
    }

    /// <summary>
    /// Appends the bytes just read (<c>state.ReadBuffer</c>) to the reassembly buffer, then
    /// extracts any complete TDS packets found and appends their human-readable log lines to
    /// <paramref name="output"/>. Leftover bytes (a partial packet waiting for more data) stay
    /// in <c>state.ReassemblyBuffer</c> and <c>state.ReassemblyLen</c> is updated. All header
    /// lines use <paramref name="arrivalTime"/> so timestamps reflect when bytes arrived
    /// at the proxy, not when the parser happened to flush them. Returns true when
    /// <paramref name="observer"/> asked to stop after this chunk.
    /// </summary>
    private bool AccumulateAndParseTds(DirectionState state, int dataLength, PacketDirection direction, string connTag, DateTime arrivalTime, List<string> output, PacketObserver? observer)
    {
        byte[] data = state.ReadBuffer;
        byte[] reassemblyBuffer = state.ReassemblyBuffer;
        int reassemblyLen = state.ReassemblyLen;
        TdsMessageAssembler assembler = state.Assembler;
        bool stop = false;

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
                state.ReassemblyLen = 0;
                return stop;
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
                state.ReassemblyLen = 0;
                return stop;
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

            if (observer is not null)
            {
                try { stop |= observer(header, reassemblyBuffer, consumed + TdsPacketHeader.HeaderSize, payloadLength); }
                catch { /* an observer failure must never affect forwarding */ }
            }

            consumed += totalLength;
        }

        // Compact: shift unconsumed bytes to front of buffer
        int remaining = reassemblyLen - consumed;
        if (consumed > 0 && remaining > 0)
            Buffer.BlockCopy(reassemblyBuffer, consumed, reassemblyBuffer, 0, remaining);

        state.ReassemblyLen = remaining;
        return stop;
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
