namespace TDSAnalyzer.Proxy;

/// <summary>
/// Stream wrapper used as the transport beneath <see cref="System.Net.Security.SslStream"/>
/// during a TDS 7.x TLS handshake. While the handshake runs, TLS records travel inside
/// TDS packets (8-byte header + payload): reads strip the header and serve the payload,
/// writes add one. After <see cref="FinishHandshake"/> the stream is a raw passthrough,
/// because post-handshake TLS records are sent without TDS framing.
///
/// Reads never buffer ahead of the current TDS packet, so bytes that follow the final
/// handshake packet stay in the socket for the SslStream to read raw.
/// </summary>
internal sealed class TdsHandshakeStream : Stream
{
    private const int HeaderSize = 8;
    private const int MaxPayload = 4088; // 4096-byte default TDS packet size minus header

    private readonly Stream _inner;
    private bool _passthrough;
    private bool _abandoned;
    private int _readRemaining;
    private byte _packetId = 1;
    private readonly byte[] _header = new byte[HeaderSize];

    public TdsHandshakeStream(Stream inner, byte writePacketType)
    {
        _inner = inner;
        WritePacketType = writePacketType;
    }

    /// <summary>TDS packet type used for outgoing handshake packets.</summary>
    public byte WritePacketType { get; set; }

    /// <summary>TDS packet type of the most recent incoming handshake packet (0 if none).</summary>
    public byte LastReadPacketType { get; private set; }

    /// <summary>Switch to raw passthrough once the TLS handshake has completed.</summary>
    public void FinishHandshake() => _passthrough = true;

    /// <summary>Drop any further writes (used so disposing the SslStream cannot emit bytes).</summary>
    public void Abandon() => _abandoned = true;

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_passthrough)
            return await _inner.ReadAsync(buffer, cancellationToken);
        if (buffer.Length == 0)
            return 0;

        while (_readRemaining == 0)
        {
            int got = 0;
            while (got < HeaderSize)
            {
                int n = await _inner.ReadAsync(_header.AsMemory(got, HeaderSize - got), cancellationToken);
                if (n == 0)
                {
                    if (got == 0)
                        return 0;
                    throw new IOException("Connection closed in the middle of a TDS handshake packet header.");
                }
                got += n;
            }

            int packetLength = (_header[2] << 8) | _header[3];
            if (packetLength < HeaderSize)
                throw new IOException($"Invalid TDS packet length {packetLength} during TLS handshake.");

            LastReadPacketType = _header[0];
            _readRemaining = packetLength - HeaderSize;
        }

        int read = await _inner.ReadAsync(buffer[..Math.Min(buffer.Length, _readRemaining)], cancellationToken);
        if (read == 0)
            return 0;
        _readRemaining -= read;
        return read;
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_abandoned)
            return;
        if (_passthrough)
        {
            await _inner.WriteAsync(buffer, cancellationToken);
            return;
        }

        int offset = 0;
        while (offset < buffer.Length)
        {
            int chunk = Math.Min(MaxPayload, buffer.Length - offset);
            int total = HeaderSize + chunk;
            byte[] packet = new byte[total];
            packet[0] = WritePacketType;
            packet[1] = 0x01; // EOM
            packet[2] = (byte)(total >> 8);
            packet[3] = (byte)total;
            packet[6] = _packetId++;
            buffer.Slice(offset, chunk).CopyTo(packet.AsMemory(HeaderSize));
            await _inner.WriteAsync(packet, cancellationToken);
            offset += chunk;
        }
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task FlushAsync(CancellationToken cancellationToken) =>
        _abandoned ? Task.CompletedTask : _inner.FlushAsync(cancellationToken);

    public override void Flush()
    {
        if (!_abandoned)
            _inner.Flush();
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
