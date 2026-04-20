using System.Text;

namespace TDSAnalyzer.Tds;

/// <summary>
/// Assembles a TDS message (which may span multiple TDS packets) by
/// accumulating payloads until the EOM (End of Message) bit is set,
/// then parses the complete token stream.
/// </summary>
public sealed class TdsMessageAssembler
{
    private byte _currentType;
    private readonly MemoryStream _payloadBuffer = new();
    private bool _assembling;

    /// <summary>
    /// Feeds a single TDS packet into the assembler.
    /// Returns parsed output lines if the message is complete (EOM), or empty if still assembling.
    /// </summary>
    public IEnumerable<string> ProcessPacket(TdsPacketHeader header, byte[] buffer, int payloadOffset, int payloadLength)
    {
        // Only assemble Tabular Result packets — these contain the token stream
        // that can span multiple packets
        if (header.Type == (byte)TdsPacketType.TabularResult)
        {
            if (!_assembling)
            {
                _payloadBuffer.SetLength(0);
                _currentType = header.Type;
                _assembling = true;
            }

            if (payloadLength > 0)
                _payloadBuffer.Write(buffer, payloadOffset, payloadLength);

            if (header.IsEndOfMessage)
            {
                _assembling = false;
                byte[] fullPayload = _payloadBuffer.ToArray();
                _payloadBuffer.SetLength(0);

                // Parse the complete token stream
                return TdsTokenParser.ParseTabularResult(fullPayload, 0, fullPayload.Length);
            }

            // Not EOM yet — still assembling
            return Enumerable.Empty<string>();
        }

        // Non-Tabular-Result packets: parse immediately (they don't span packets)
        _assembling = false;
        _payloadBuffer.SetLength(0);
        return ParseSinglePacket(header, buffer, payloadOffset, payloadLength);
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
            yield return $"  RPC Request payload: {length} bytes";

        if (header.Type == (byte)TdsPacketType.Attention)
            yield return "  Attention signal (cancel request)";

        if (header.Type == (byte)TdsPacketType.BulkLoad)
            yield return $"  Bulk Load payload: {length} bytes";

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
