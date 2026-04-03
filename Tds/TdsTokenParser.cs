using System.Text;

namespace TDSAnalyzer.Tds;

/// <summary>
/// Parses the TDS token stream inside Tabular Result (0x04) packets and
/// SQL Batch (0x01) packets.
/// </summary>
public static class TdsTokenParser
{
    // Token type constants
    private const byte TokenColMetadata = 0x81;
    private const byte TokenRow = 0xD1;
    private const byte TokenDone = 0xFD;
    private const byte TokenDoneProc = 0xFE;
    private const byte TokenDoneInProc = 0xFF;
    private const byte TokenError = 0xAA;
    private const byte TokenInfo = 0xAB;
    private const byte TokenEnvChange = 0xE3;
    private const byte TokenLoginAck = 0xAD;

    /// <summary>
    /// Parses tokens from a Tabular Result packet payload and returns
    /// human-readable descriptions of each token found.
    /// </summary>
    public static IEnumerable<string> ParseTabularResult(byte[] payload, int offset, int length)
    {
        int end = offset + length;
        int pos = offset;
        while (pos < end)
        {
            byte token = payload[pos];
            pos++;

            switch (token)
            {
                case TokenColMetadata:
                {
                    yield return $"  Token: COLMETADATA (0x{token:X2}) — column definitions";
                    // Variable-length body — stop parsing further
                    yield break;
                }
                case TokenRow:
                {
                    yield return $"  Token: ROW (0x{token:X2}) — data row";
                    yield break;
                }
                case TokenDone:
                case TokenDoneProc:
                case TokenDoneInProc:
                {
                    string tokenName = token switch
                    {
                        TokenDone => "DONE",
                        TokenDoneProc => "DONEPROC",
                        _ => "DONEINPROC"
                    };
                    if (pos + 8 <= end)
                    {
                        ushort status = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        uint rowCount = (uint)(payload[pos + 4] | (payload[pos + 5] << 8) | (payload[pos + 6] << 16) | (payload[pos + 7] << 24));
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Status: 0x{status:X4} | RowCount: {rowCount}";
                        pos += 8;
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2})";
                        yield break;
                    }
                    break;
                }
                case TokenError:
                case TokenInfo:
                {
                    string tokenName = token == TokenError ? "ERROR" : "INFO";
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    if (pos + tokenLen > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }

                    // number (4), state (1), class/severity (1) = 6 bytes, then message as US_VARCHAR (2-byte len + UTF-16LE)
                    if (tokenLen >= 6)
                    {
                        int number = payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24);
                        byte msgState = payload[pos + 4];
                        byte severity = payload[pos + 5];
                        int innerPos = pos + 6;

                        string messageText = string.Empty;
                        if (innerPos + 2 <= pos + tokenLen)
                        {
                            ushort msgLen = (ushort)(payload[innerPos] | (payload[innerPos + 1] << 8));
                            innerPos += 2;
                            int byteLen = msgLen * 2;
                            if (innerPos + byteLen <= pos + tokenLen)
                                messageText = Encoding.Unicode.GetString(payload, innerPos, byteLen);
                        }

                        yield return $"  Token: {tokenName} (0x{token:X2}) | Number: {number} | Severity: {severity} | State: {msgState} | Message: {messageText}";
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2})";
                    }
                    pos += tokenLen;
                    break;
                }
                case TokenEnvChange:
                {
                    if (pos + 2 > end) { yield return $"  Token: ENVCHANGE (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    byte changeType = pos < end ? payload[pos] : (byte)0;
                    yield return $"  Token: ENVCHANGE (0x{token:X2}) | ChangeType: 0x{changeType:X2} | Length: {tokenLen}";
                    pos += tokenLen;
                    break;
                }
                case TokenLoginAck:
                {
                    if (pos + 2 > end) { yield return $"  Token: LOGINACK (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    yield return $"  Token: LOGINACK (0x{token:X2}) — login acknowledged | Length: {tokenLen}";
                    pos += tokenLen;
                    break;
                }
                default:
                    yield return $"  Token: 0x{token:X2} (unknown or unparsed)";
                    // Cannot determine length of unknown token — stop parsing
                    yield break;
            }
        }
    }

    /// <summary>
    /// Extracts the SQL query text from a SQL Batch packet payload (UTF-16LE encoded).
    /// </summary>
    public static string? ExtractSqlBatchText(byte[] buffer, int offset, int length)
    {
        if (length == 0)
            return null;
        // SQL Batch payload is the SQL text in UTF-16LE (no length prefix)
        return Encoding.Unicode.GetString(buffer, offset, length);
    }
}
