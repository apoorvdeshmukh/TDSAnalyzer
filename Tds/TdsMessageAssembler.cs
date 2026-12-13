using System.Text;

namespace TDSAnalyzer.Tds;

/// <summary>
/// Assembles a TDS message (which may span multiple TDS packets) by
/// accumulating payloads until the EOM (End of Message) bit is set,
/// then parses the complete token stream.
/// </summary>
public sealed class TdsMessageAssembler
{
    // Bulk loads can be arbitrarily large; past this size only the byte count is logged.
    private const int MaxBulkLoadDecodeBytes = 4 * 1024 * 1024;

    private byte _currentType;
    private readonly MemoryStream _payloadBuffer = new();
    private long _messageBytes;
    private bool _assembling;
    public bool Pending => _assembling;

    /// <summary>
    /// Feeds a single TDS packet into the assembler.
    /// Returns parsed output lines if the message is complete (EOM), or empty if still assembling.
    /// </summary>
    public IEnumerable<string> ProcessPacket(TdsPacketHeader header, byte[] buffer, int payloadOffset, int payloadLength, TdsSession? session = null)
    {
        if (_assembling && _currentType != header.Type)
        {
            _assembling = false;
            _payloadBuffer.SetLength(0);
            throw new InvalidDataException("Packet type changed before EOM");
        }

        if (!_assembling && header.IsEndOfMessage && payloadOffset == 0 && payloadLength == buffer.Length)
            return Decode(header, buffer, payloadLength, session);

        if (!_assembling)
        {
            _currentType = header.Type;
            _messageBytes = 0;
            _assembling = true;
        }

        _messageBytes += payloadLength;
        int limit = header.Type == (byte)TdsPacketType.BulkLoad ? MaxBulkLoadDecodeBytes : 64 * 1024 * 1024;
        if (_messageBytes <= limit) _payloadBuffer.Write(buffer, payloadOffset, payloadLength);
        else _payloadBuffer.SetLength(0);
        if (!header.IsEndOfMessage) return [];

        _assembling = false;
        byte[] payload = _payloadBuffer.ToArray();
        _payloadBuffer.SetLength(0);
        if (_payloadBuffer.Capacity > MaxBulkLoadDecodeBytes) _payloadBuffer.Capacity = 0;
        if (_messageBytes > limit && header.Type != (byte)TdsPacketType.BulkLoad)
            return [$"[message exceeds {limit} B, {_messageBytes} B skipped]"];
        return Decode(header, payload, _messageBytes, session);
    }

    private static IEnumerable<string> Decode(TdsPacketHeader header, byte[] data, long size, TdsSession? session)
    {
        return (TdsPacketType)header.Type switch
        {
            TdsPacketType.BulkLoad => ParseBulkLoad(data, size),
            // Responses to PRELOGIN and encapsulated TLS can use packet type 04.
            TdsPacketType.TabularResult when data.Length > 0 && data[0] is <= 7 or >= 0x14 and <= 0x17
                => TdsTokenParser.ParsePreLogin(data, 0, data.Length),
            TdsPacketType.TabularResult => TdsTokenParser.ParseTabularResult(data, 0, data.Length, session),
            _ => ParseSinglePacket(header, data, 0, data.Length)
        };
    }

    /// <summary>
    /// Parses a Bulk Load message (packet type 0x07): COLMETADATA + ROW/NBCROW + DONE,
    /// the same token stream a server sends for a result set. Messages over
    /// <see cref="MaxBulkLoadDecodeBytes"/> are not buffered, so only their size is reported.
    /// </summary>
    private static IEnumerable<string> ParseBulkLoad(byte[] payload, long totalBytes)
    {
        yield return $"  Bulk Load payload: {totalBytes} bytes";

        if (payload.Length == 0)
        {
            if (totalBytes > 0)
                yield return $"  (larger than {MaxBulkLoadDecodeBytes} bytes — rows not decoded)";
            yield break;
        }

        foreach (string line in TdsTokenParser.ParseTabularResult(payload, 0, payload.Length))
            yield return line;
    }

    /// <summary>
    /// Parses a non-Tabular-Result packet payload.
    /// </summary>
    private static IEnumerable<string> ParseSinglePacket(TdsPacketHeader header, byte[] buffer, int offset, int length)
    {
        if (header.Type == (byte)TdsPacketType.SqlBatch)
        {
            string? sql = TdsTokenParser.ExtractSqlBatchText(buffer, offset, length);
            if (sql is not null)
                yield return $"  SQL: {sql}";
        }

        if (header.Type == (byte)TdsPacketType.PreLogin)
        {
            foreach (string optDesc in TdsTokenParser.ParsePreLogin(buffer, offset, length))
                yield return optDesc;
        }

        if (header.Type == (byte)TdsPacketType.RpcRequest)
        {
            foreach (string line in TdsTokenParser.ParseRpcRequest(buffer, offset, length))
                yield return line;
        }

        if (header.Type == (byte)TdsPacketType.Attention)
            yield return "  Attention signal (cancel request)";

        if (header.Type == (byte)TdsPacketType.TransactionManagerRequest)
            yield return $"  Transaction Manager Request payload: {length} bytes";

        if (header.Type == (byte)TdsPacketType.Login7)
        {
            foreach (string line in TdsTokenParser.ParseLogin7(buffer, offset, length))
                yield return line;
        }

        if (header.Type == (byte)TdsPacketType.Sspi)
            yield return $"  SSPI payload: {length} bytes";

        if (header.Type == (byte)TdsPacketType.FederatedAuthToken)
            yield return $"  Federated Auth Token payload: {length} bytes";
    }
}
