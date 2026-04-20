using System.Text;

namespace TDSAnalyzer.Tds;

/// <summary>
/// All TDS token types as defined by the MS-TDS specification and
/// SqlClient TdsEnums.cs (SQL* constants).
/// Reference: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/135d0ebe-5c4c-4a56-97db-c71c4325ee32
/// </summary>
public static class TdsTokenType
{
    // Fixed-length tokens
    public const byte Offset = 0x78;           // SQLOFFSET — Offset in query
    public const byte ReturnStatus = 0x79;     // SQLRETURNSTATUS — Return status of an RPC
    public const byte ProcId = 0x7C;           // SQLPROCID — (unused)

    // Variable-length tokens (length is 2-byte unsigned short after token byte)
    public const byte ColMetadata = 0x81;      // SQLCOLMETADATA — Column metadata
    public const byte AltMetadata = 0x88;      // SQLALTMETADATA — Alternate column metadata
    public const byte ColName = 0xA0;          // SQLCOLNAME — Column name (pre-7.0)
    public const byte ColFmt = 0xA1;           // SQLCOLFMT — Column format (pre-7.0)
    public const byte ResColSrcs = 0xA2;       // SQLRESCOLSRCS — Result set column sources (TDS 7.4+)
    public const byte DataClassification = 0xA3; // SQLDATACLASSIFICATION — Data classification (TDS 7.4+)
    public const byte TabName = 0xA4;          // SQLTABNAME — Table name
    public const byte ColInfo = 0xA5;          // SQLCOLINFO — Column detail information
    public const byte AltName = 0xA7;          // SQLALTNAME — Alternate column name
    public const byte AltFmt = 0xA8;           // SQLALTFMT — Alternate column format
    public const byte Order = 0xA9;            // SQLORDER — Order of columns
    public const byte Error = 0xAA;            // SQLERROR — Error message
    public const byte Info = 0xAB;             // SQLINFO — Informational message
    public const byte ReturnValue = 0xAC;      // SQLRETURNVALUE — Return value of an RPC
    public const byte LoginAck = 0xAD;         // SQLLOGINACK — Login acknowledgment
    public const byte FeatureExtAck = 0xAE;    // SQLFEATUREEXTACK — Feature extension ack (TDS 7.4+)
    public const byte AltControl = 0xAF;       // SQLALTCONTROL — Alternate control
    public const byte Row = 0xD1;              // SQLROW — Row data
    public const byte NbcRow = 0xD2;           // SQLNBCROW — Null-bit-compressed row data
    public const byte AltRow = 0xD3;           // SQLALTROW — Alternate row data
    public const byte EnvChange = 0xE3;        // SQLENVCHANGE — Environment change notification
    public const byte SessionState = 0xE4;     // SQLSESSIONSTATE — Session state (TDS 7.4+)
    public const byte Sspi = 0xED;             // SQLSSPI — SSPI data
    public const byte FedAuthInfo = 0xEE;      // SQLFEDAUTHINFO — Federated auth info
    public const byte Done = 0xFD;             // SQLDONE — Done
    public const byte DoneProc = 0xFE;         // SQLDONEPROC — Done (stored procedure)
    public const byte DoneInProc = 0xFF;       // SQLDONEINPROC — Done (inside stored procedure)

    /// <summary>Returns a human-readable name for the given token byte.</summary>
    public static string GetName(byte token) =>
        token switch
        {
            Offset => "OFFSET",
            ReturnStatus => "RETURNSTATUS",
            ProcId => "PROCID",
            ColMetadata => "COLMETADATA",
            AltMetadata => "ALTMETADATA",
            ColName => "COLNAME",
            ColFmt => "COLFMT",
            ResColSrcs => "RESCOLSRCS",
            DataClassification => "DATACLASSIFICATION",
            TabName => "TABNAME",
            ColInfo => "COLINFO",
            AltName => "ALTNAME",
            AltFmt => "ALTFMT",
            Order => "ORDER",
            Error => "ERROR",
            Info => "INFO",
            ReturnValue => "RETURNVALUE",
            LoginAck => "LOGINACK",
            FeatureExtAck => "FEATUREEXTACK",
            AltControl => "ALTCONTROL",
            Row => "ROW",
            NbcRow => "NBCROW",
            AltRow => "ALTROW",
            EnvChange => "ENVCHANGE",
            SessionState => "SESSIONSTATE",
            Sspi => "SSPI",
            FedAuthInfo => "FEDAUTHINFO",
            Done => "DONE",
            DoneProc => "DONEPROC",
            DoneInProc => "DONEINPROC",
            _ => $"UNKNOWN(0x{token:X2})"
        };

    /// <summary>
    /// Determines the token length class based on the MS-TDS token type byte encoding.
    /// Token body sizes:
    ///   - Fixed 4-byte: OFFSET, RETURNSTATUS
    ///   - Fixed 8-byte: DONE, DONEPROC, DONEINPROC, PROCID (legacy 4-byte DBID + 4-byte PROCID)
    ///   - Variable-length with 2-byte unsigned short prefix: most metadata/info tokens
    ///   - Special tokens (COLMETADATA, ROW, NBCROW, etc.) that need custom/context-dependent parsing
    /// </summary>
    public static TokenLengthClass GetLengthClass(byte token) =>
        token switch
        {
            // Fixed-length tokens (known fixed sizes)
            Done or DoneProc or DoneInProc => TokenLengthClass.Fixed8,
            Offset => TokenLengthClass.Fixed4,
            ReturnStatus => TokenLengthClass.Fixed4,
            ProcId => TokenLengthClass.Fixed8,

            // Special tokens requiring custom-length parsing
            ColMetadata => TokenLengthClass.Special,
            Row => TokenLengthClass.Special,
            NbcRow => TokenLengthClass.Special,
            AltRow => TokenLengthClass.Special,
            FeatureExtAck => TokenLengthClass.Special,
            DataClassification => TokenLengthClass.Special,

            // Variable-length tokens with 2-byte unsigned short length prefix
            AltMetadata or ColName or ColFmt or ResColSrcs
            or TabName or ColInfo or AltName or AltFmt
            or Order or Error or Info or ReturnValue
            or LoginAck or AltControl or EnvChange
            or SessionState or Sspi or FedAuthInfo => TokenLengthClass.UShortLength,

            // Unknown token — cannot determine length
            _ => TokenLengthClass.Unknown
        };
}

/// <summary>Token length classification for stream parsing.</summary>
public enum TokenLengthClass
{
    /// <summary>Fixed 4-byte body.</summary>
    Fixed4,
    /// <summary>Fixed 8-byte body.</summary>
    Fixed8,
    /// <summary>Body length given by a 2-byte unsigned short prefix.</summary>
    UShortLength,
    /// <summary>Token with a complex/special body structure that needs custom parsing.</summary>
    Special,
    /// <summary>Unknown token — length cannot be determined.</summary>
    Unknown
}

/// <summary>
/// Parses the TDS token stream inside Tabular Result (0x04) packets and
/// SQL Batch (0x01) packets.
/// All token types from the MS-TDS specification are recognized.
/// </summary>
public static class TdsTokenParser
{
    /// <summary>
    /// Parses tokens from a Tabular Result packet payload and returns
    /// human-readable descriptions of each token found.
    /// Tracks COLMETADATA to decode ROW/NBCROW tokens and format result sets.
    /// </summary>
    public static IEnumerable<string> ParseTabularResult(byte[] payload, int offset, int length)
    {
        int end = offset + length;
        int pos = offset;
        List<ColumnInfo>? currentColumns = null;
        List<string?[]> pendingRows = new();

        while (pos < end)
        {
            byte token = payload[pos];
            pos++;

            string tokenName = TdsTokenType.GetName(token);
            var lengthClass = TdsTokenType.GetLengthClass(token);

            switch (token)
            {
                // ── DONE / DONEPROC / DONEINPROC (fixed 8 bytes) ────────────
                case TdsTokenType.Done:
                case TdsTokenType.DoneProc:
                case TdsTokenType.DoneInProc:
                {
                    // Flush any pending result set rows before the DONE marker
                    if (currentColumns is not null && pendingRows.Count > 0)
                    {
                        foreach (var line in TdsColumnParser.FormatResultSetTable(currentColumns, pendingRows))
                            yield return line;
                        pendingRows.Clear();
                    }

                    if (pos + 8 <= end)
                    {
                        ushort status = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        // CurCmd: the current SQL command type being completed
                        ushort curCmd = (ushort)(payload[pos + 2] | (payload[pos + 3] << 8));
                        // DoneRowCount is 8 bytes in TDS 7.2+; read lower 4 for display
                        long rowCount = (uint)(payload[pos + 4] | (payload[pos + 5] << 8)
                            | (payload[pos + 6] << 16) | (payload[pos + 7] << 24));
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Status: 0x{status:X4} | CurCmd: 0x{curCmd:X4} | RowCount: {rowCount}";
                        pos += 8;
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]";
                        yield break;
                    }
                    break;
                }

                // ── RETURNSTATUS (fixed 4 bytes — Int32) ────────────────────
                case TdsTokenType.ReturnStatus:
                {
                    if (pos + 4 <= end)
                    {
                        int returnValue = payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24);
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Value: {returnValue}";
                        pos += 4;
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]";
                        yield break;
                    }
                    break;
                }

                // ── OFFSET (fixed 4 bytes) ──────────────────────────────────
                case TdsTokenType.Offset:
                {
                    if (pos + 4 <= end)
                    {
                        ushort id = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        ushort byteOffset = (ushort)(payload[pos + 2] | (payload[pos + 3] << 8));
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Id: {id} | Offset: {byteOffset}";
                        pos += 4;
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]";
                        yield break;
                    }
                    break;
                }

                // ── ERROR / INFO (variable-length with detailed fields) ─────
                case TdsTokenType.Error:
                case TdsTokenType.Info:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    if (pos + tokenLen > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }

                    // number (4), state (1), class/severity (1) = 6 bytes, then message as US_VARCHAR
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

                // ── ENVCHANGE (variable-length with change type) ────────────
                case TdsTokenType.EnvChange:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    byte changeType = pos < end ? payload[pos] : (byte)0;
                    string changeDesc = GetEnvChangeDescription(changeType);
                    yield return $"  Token: {tokenName} (0x{token:X2}) | ChangeType: 0x{changeType:X2} ({changeDesc}) | Length: {tokenLen}";
                    pos += tokenLen;
                    break;
                }

                // ── LOGINACK (variable-length) ──────────────────────────────
                case TdsTokenType.LoginAck:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;

                    if (tokenLen >= 10 && pos + tokenLen <= end)
                    {
                        byte iface = payload[pos];
                        uint tdsVersion = (uint)((payload[pos + 1] << 24) | (payload[pos + 2] << 16) | (payload[pos + 3] << 8) | payload[pos + 4]);
                        byte progNameLen = payload[pos + 5];
                        string progName = string.Empty;
                        if (pos + 6 + progNameLen * 2 <= pos + tokenLen)
                            progName = Encoding.Unicode.GetString(payload, pos + 6, progNameLen * 2);

                        yield return $"  Token: {tokenName} (0x{token:X2}) | Interface: {(iface == 1 ? "SQL" : $"0x{iface:X2}")} | TDSVersion: 0x{tdsVersion:X8} | Server: {progName}";
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) — login acknowledged | Length: {tokenLen}";
                    }
                    pos += tokenLen;
                    break;
                }

                // ── RETURNVALUE (variable-length) ───────────────────────────
                case TdsTokenType.ReturnValue:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    yield return $"  Token: {tokenName} (0x{token:X2}) | Length: {tokenLen}";
                    pos += tokenLen;
                    break;
                }

                // ── ORDER (variable-length) ─────────────────────────────────
                case TdsTokenType.Order:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    yield return $"  Token: {tokenName} (0x{token:X2}) | Length: {tokenLen}";
                    pos += tokenLen;
                    break;
                }

                // ── FEATUREEXTACK (special — terminated by 0xFF byte) ───────
                case TdsTokenType.FeatureExtAck:
                {
                    yield return $"  Token: {tokenName} (0x{token:X2}) — feature extension acknowledgement";
                    // Each feature: 1 byte FeatureId + 4 bytes DataLen + DataLen bytes
                    // Terminated by FeatureId = 0xFF
                    while (pos < end)
                    {
                        byte featureId = payload[pos];
                        pos++;
                        if (featureId == 0xFF)
                            break;
                        if (pos + 4 > end)
                        {
                            yield return $"    Feature: 0x{featureId:X2} [truncated]";
                            yield break;
                        }
                        uint dataLen = (uint)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                        pos += 4;
                        string featureName = GetFeatureIdName(featureId);
                        yield return $"    Feature: {featureName} (0x{featureId:X2}) | DataLength: {dataLen}";
                        pos += (int)dataLen;
                    }
                    break;
                }

                // ── SESSIONSTATE (variable-length with 4-byte length prefix) ─
                case TdsTokenType.SessionState:
                {
                    if (pos + 4 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    uint tokenLen = (uint)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                    pos += 4;
                    yield return $"  Token: {tokenName} (0x{token:X2}) | Length: {tokenLen}";
                    pos += (int)tokenLen;
                    break;
                }

                // ── FEDAUTHINFO (variable-length with 4-byte length prefix) ─
                case TdsTokenType.FedAuthInfo:
                {
                    if (pos + 4 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    uint tokenLen = (uint)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                    pos += 4;
                    yield return $"  Token: {tokenName} (0x{token:X2}) — federated auth info | Length: {tokenLen}";
                    pos += (int)tokenLen;
                    break;
                }

                // ── SSPI (variable-length with 2-byte length prefix) ────────
                case TdsTokenType.Sspi:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    yield return $"  Token: {tokenName} (0x{token:X2}) — SSPI data | Length: {tokenLen}";
                    pos += tokenLen;
                    break;
                }

                // ── COLMETADATA (special complex structure) ─────────────────
                case TdsTokenType.ColMetadata:
                {
                    // Flush any pending result set from a previous COLMETADATA
                    if (currentColumns is not null && pendingRows.Count > 0)
                    {
                        foreach (var line in TdsColumnParser.FormatResultSetTable(currentColumns, pendingRows))
                            yield return line;
                    }
                    pendingRows.Clear();

                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort colCount = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    if (colCount == 0xFFFF)
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) — no metadata (0xFFFF)";
                        pos += 2;
                        currentColumns = null;
                    }
                    else
                    {
                        // pos points at colCount; ParseColMetadata reads from there
                        var (columns, bytesConsumed) = TdsColumnParser.ParseColMetadata(payload, pos, end);
                        pos += bytesConsumed;
                        currentColumns = columns;

                        var colDescs = columns.Select(c =>
                            c.Precision > 0 ? $"{c.Name} ({c.TypeName}({c.Precision},{c.Scale}))"
                            : c.MaxLength > 0 && c.MaxLength != 0xFFFF ? $"{c.Name} ({c.TypeName}({c.MaxLength}))"
                            : c.MaxLength == 0xFFFF || c.MaxLength == -1 ? $"{c.Name} ({c.TypeName}(max))"
                            : $"{c.Name} ({c.TypeName})");
                        yield return $"  Token: {tokenName} (0x{token:X2}) — {colCount} column(s): {string.Join(", ", colDescs)}";
                    }
                    break;
                }

                // ── ROW / NBCROW / ALTROW (special — depends on preceding COLMETADATA) ──
                case TdsTokenType.Row:
                case TdsTokenType.NbcRow:
                case TdsTokenType.AltRow:
                {
                    if (currentColumns is null || currentColumns.Count == 0)
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) — data row (no column metadata to decode)";
                        // Cannot parse without column metadata context
                        // Flush any pending rows
                        if (currentColumns is not null && pendingRows.Count > 0)
                        {
                            foreach (var line in TdsColumnParser.FormatResultSetTable(currentColumns, pendingRows))
                                yield return line;
                            pendingRows.Clear();
                        }
                        yield break;
                    }

                    var (values, bytesConsumed2) = token == TdsTokenType.NbcRow
                        ? TdsColumnParser.ReadNbcRow(payload, pos, end, currentColumns)
                        : TdsColumnParser.ReadRow(payload, pos, end, currentColumns);
                    pos += bytesConsumed2;
                    pendingRows.Add(values);
                    break;
                }

                // ── DATACLASSIFICATION (special — complex nested structure) ──
                case TdsTokenType.DataClassification:
                {
                    yield return $"  Token: {tokenName} (0x{token:X2}) — sensitivity classification data";
                    // Complex nested structure — stop parsing
                    yield break;
                }

                // ── All other variable-length tokens with 2-byte prefix ─────
                default:
                {
                    if (lengthClass == TokenLengthClass.UShortLength)
                    {
                        if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                        ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2;
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Length: {tokenLen}";
                        pos += tokenLen;
                    }
                    else if (lengthClass == TokenLengthClass.Fixed4)
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2})";
                        pos += 4;
                    }
                    else if (lengthClass == TokenLengthClass.Fixed8)
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2})";
                        pos += 8;
                    }
                    else
                    {
                        yield return $"  Token: 0x{token:X2} (unrecognized)";
                        // Cannot determine length — stop parsing
                        yield break;
                    }
                    break;
                }
            }
        }

        // Flush any remaining rows at end of payload
        if (currentColumns is not null && pendingRows.Count > 0)
        {
            foreach (var line in TdsColumnParser.FormatResultSetTable(currentColumns, pendingRows))
                yield return line;
        }
    }

    /// <summary>
    /// Extracts the SQL query text from a SQL Batch packet payload (UTF-16LE encoded).
    /// The payload may begin with an ALL_HEADERS rule; this method attempts to skip it.
    /// </summary>
    public static string? ExtractSqlBatchText(byte[] buffer, int offset, int length)
    {
        if (length == 0)
            return null;

        int pos = offset;
        int end = offset + length;

        // TDS 7.2+: SQL Batch starts with ALL_HEADERS (4-byte TotalLength including itself).
        // If the first 4 bytes look like a valid ALL_HEADERS length, skip past it.
        if (length >= 4)
        {
            uint totalHeaderLength = (uint)(buffer[pos] | (buffer[pos + 1] << 8) | (buffer[pos + 2] << 16) | (buffer[pos + 3] << 24));
            if (totalHeaderLength >= 4 && totalHeaderLength <= (uint)length)
            {
                pos += (int)totalHeaderLength;
            }
        }

        int remaining = end - pos;
        if (remaining <= 0)
            return null;

        return Encoding.Unicode.GetString(buffer, pos, remaining);
    }

    /// <summary>
    /// Parses a Login7 packet payload and returns descriptions of key fields.
    /// MS-TDS 2.2.6.4 LOGIN7
    /// </summary>
    public static IEnumerable<string> ParseLogin7(byte[] payload, int offset, int length)
    {
        if (length < 94)
        {
            yield return $"  Login7 payload: {length} bytes [too short]";
            yield break;
        }

        int end = offset + length;

        // Fixed header fields (all little-endian)
        uint totalLength = BitConverter.ToUInt32(payload, offset);
        uint tdsVersion = BitConverter.ToUInt32(payload, offset + 4);
        uint packetSize = BitConverter.ToUInt32(payload, offset + 8);
        uint clientProgVer = BitConverter.ToUInt32(payload, offset + 12);
        uint clientPid = BitConverter.ToUInt32(payload, offset + 16);
        uint connectionId = BitConverter.ToUInt32(payload, offset + 20);
        byte optionFlags1 = payload[offset + 24];
        byte optionFlags2 = payload[offset + 25];
        byte typeFlags = payload[offset + 26];
        byte optionFlags3 = payload[offset + 27];
        uint clientTimeZone = BitConverter.ToUInt32(payload, offset + 28);
        uint clientLcid = BitConverter.ToUInt32(payload, offset + 32);

        string tdsVerStr = tdsVersion switch
        {
            0x74000004 => "7.4 (SQL 2012+)",
            0x730B0003 => "7.3B (SQL 2008R2)",
            0x730A0003 => "7.3A (SQL 2008)",
            0x72090002 => "7.2 (SQL 2005)",
            0x71000001 => "7.1 (SQL 2000)",
            _ => $"0x{tdsVersion:X8}"
        };

        yield return $"  Login7: TDS Version={tdsVerStr} | PacketSize={packetSize} | ClientPID={clientPid}";

        // Variable-length data offsets (each is 2-byte offset + 2-byte length from offset+36)
        // The offsets are relative to the start of the Login7 payload
        string ReadUcs2(int fieldOffset, int fieldLen)
        {
            if (fieldLen == 0) return "";
            int absOff = offset + fieldOffset;
            int byteLen = fieldLen * 2;
            if (absOff + byteLen > end) return "[truncated]";
            return Encoding.Unicode.GetString(payload, absOff, byteLen);
        }

        ushort ReadUInt16(int pos) => (ushort)(payload[pos] | (payload[pos + 1] << 8));

        // Offset/length pairs start at offset+36, each pair is 4 bytes (2 offset + 2 length)
        int pairBase = offset + 36;
        // ibHostName/cchHostName
        string hostName = ReadUcs2(ReadUInt16(pairBase), ReadUInt16(pairBase + 2));
        // ibUserName/cchUserName
        string userName = ReadUcs2(ReadUInt16(pairBase + 4), ReadUInt16(pairBase + 6));
        // ibPassword/cchPassword — skip display (security)
        // ibAppName/cchAppName
        string appName = ReadUcs2(ReadUInt16(pairBase + 12), ReadUInt16(pairBase + 14));
        // ibServerName/cchServerName
        string serverName = ReadUcs2(ReadUInt16(pairBase + 16), ReadUInt16(pairBase + 18));
        // ibUnused/cbUnused (extension pointer at offset+36+20)
        ushort extOffset = ReadUInt16(pairBase + 20);
        ushort extLength = ReadUInt16(pairBase + 22);
        // ibCltIntName/cchCltIntName
        string clientIntName = ReadUcs2(ReadUInt16(pairBase + 24), ReadUInt16(pairBase + 26));
        // ibLanguage/cchLanguage
        string language = ReadUcs2(ReadUInt16(pairBase + 28), ReadUInt16(pairBase + 30));
        // ibDatabase/cchDatabase
        string database = ReadUcs2(ReadUInt16(pairBase + 32), ReadUInt16(pairBase + 34));

        if (hostName.Length > 0) yield return $"    HostName: {hostName}";
        if (userName.Length > 0) yield return $"    UserName: {userName}";
        if (appName.Length > 0) yield return $"    AppName: {appName}";
        if (serverName.Length > 0) yield return $"    ServerName: {serverName}";
        if (clientIntName.Length > 0) yield return $"    ClientInterface: {clientIntName}";
        if (language.Length > 0) yield return $"    Language: {language}";
        if (database.Length > 0) yield return $"    Database: {database}";

        // OptionFlags summary
        bool intSecurity = (optionFlags2 & 0x80) != 0;
        if (intSecurity) yield return "    Authentication: Integrated (SSPI)";

        // FeatureExt — the Extension field (ibExtension/cbExtension) at pairBase+20
        // If cbExtension > 0, it points to a 4-byte offset (relative to payload start) 
        // that itself points to the FeatureExt data.
        // Per MS-TDS: ibExtension points to a DWORD (ibFeatureExtLong) followed by extension data.
        if (extLength > 0 && extOffset > 0)
        {
            int extAbs = offset + extOffset;
            if (extAbs + 4 <= end)
            {
                uint featureExtOffset = BitConverter.ToUInt32(payload, extAbs);
                int fePos = offset + (int)featureExtOffset;
                if (fePos > 0 && fePos < end)
                {
                    yield return "    FeatureExt:";
                    while (fePos < end)
                    {
                        byte featureId = payload[fePos];
                        fePos++;
                        if (featureId == 0xFF)
                            break;
                        if (fePos + 4 > end)
                        {
                            yield return $"      Feature: {GetFeatureIdName(featureId)} (0x{featureId:X2}) [truncated]";
                            break;
                        }
                        uint dataLen = BitConverter.ToUInt32(payload, fePos);
                        fePos += 4;
                        string featureName = GetFeatureIdName(featureId);
                        yield return $"      Feature: {featureName} (0x{featureId:X2}) | DataLength: {dataLen}";
                        fePos += (int)dataLen;
                    }
                }
            }
        }
    }

    /// <summary>
    /// Parses a PreLogin packet payload and returns descriptions of each option.
    /// </summary>
    public static IEnumerable<string> ParsePreLogin(byte[] payload, int offset, int length)
    {
        if (length < 1)
            yield break;

        int end = offset + length;
        byte firstByte = payload[offset];

        // Detect TLS records wrapped in PreLogin packets.
        // After the initial PreLogin option exchange, the client and server perform a
        // TLS handshake using PreLogin (0x12) as the transport. TLS records start with:
        //   0x14 = ChangeCipherSpec, 0x15 = Alert, 0x16 = Handshake, 0x17 = ApplicationData
        if (firstByte >= 0x14 && firstByte <= 0x17)
        {
            foreach (string line in ParseTlsRecords(payload, offset, length))
                yield return line;
            yield break;
        }

        // Standard PreLogin option negotiation:
        // Consists of option entries followed by a terminator (0xFF),
        // then the option data. Each option entry: 1 byte type, 2 bytes offset, 2 bytes length.
        int pos = offset;
        var options = new List<(byte Type, ushort DataOffset, ushort DataLength)>();
        while (pos < end)
        {
            byte optionType = payload[pos];
            if (optionType == 0xFF)
            {
                pos++;
                break;
            }

            // Valid PreLogin option types are 0x00–0x07; anything else means we're
            // reading into the data region or the payload isn't a standard PreLogin.
            if (optionType > 0x07)
            {
                yield return $"  PreLogin: unexpected option byte 0x{optionType:X2} at position {pos - offset}, stopping parse";
                yield break;
            }

            if (pos + 5 > end)
            {
                yield return $"  PreLogin: option 0x{optionType:X2} [truncated]";
                yield break;
            }
            ushort dataOffset = (ushort)((payload[pos + 1] << 8) | payload[pos + 2]);
            ushort dataLength = (ushort)((payload[pos + 3] << 8) | payload[pos + 4]);

            // Sanity-check: offsets must be within the payload
            if (dataOffset > length || dataOffset + dataLength > length)
            {
                yield return $"  PreLogin: {GetPreLoginOptionName(optionType)} (0x{optionType:X2}) | Offset: {dataOffset} | Length: {dataLength} [out of bounds]";
                yield break;
            }

            options.Add((optionType, dataOffset, dataLength));
            pos += 5;
        }

        foreach (var (optType, dataOff, dataLen) in options)
        {
            string optName = GetPreLoginOptionName(optType);
            int absOff = offset + dataOff;
            string detail = string.Empty;

            if (absOff + dataLen <= end)
            {
                detail = optType switch
                {
                    0x00 when dataLen >= 6 => // VERSION
                        $" — {payload[absOff]}.{payload[absOff + 1]}.{(ushort)((payload[absOff + 2] << 8) | payload[absOff + 3])} (Build {(ushort)((payload[absOff + 4] << 8) | payload[absOff + 5])})",
                    0x01 when dataLen >= 1 => // ENCRYPTION
                        $" — {GetEncryptionName(payload[absOff])}",
                    0x02 => // INSTOPT
                        $" — \"{System.Text.Encoding.ASCII.GetString(payload, absOff, Math.Max(0, dataLen - 1)).TrimEnd('\0')}\"",
                    0x03 when dataLen >= 4 => // THREADID
                        $" — 0x{((uint)(payload[absOff] << 24 | payload[absOff + 1] << 16 | payload[absOff + 2] << 8 | payload[absOff + 3])):X8}",
                    0x04 when dataLen >= 1 => // MARS
                        $" — {(payload[absOff] == 0 ? "Off" : "On")}",
                    0x05 when dataLen >= 36 => // TRACEID (16-byte connId + 16-byte activityId + 4-byte seq)
                        $" — {new Guid(payload.AsSpan(absOff, 16))}",
                    0x06 when dataLen >= 1 => // FEDAUTHREQUIRED
                        $" — {(payload[absOff] == 0 ? "Not required" : "Required")}",
                    _ => $" — {dataLen} byte(s)"
                };
            }

            yield return $"  PreLogin: {optName} (0x{optType:X2}) | Offset: {dataOff} | Length: {dataLen}{detail}";
        }
    }

    private static IEnumerable<string> ParseTlsRecords(byte[] payload, int offset, int length)
    {
        int end = offset + length;
        int pos = offset;

        while (pos + 5 <= end)
        {
            byte contentType = payload[pos];
            ushort tlsVersion = (ushort)((payload[pos + 1] << 8) | payload[pos + 2]);
            ushort recordLen = (ushort)((payload[pos + 3] << 8) | payload[pos + 4]);

            string typeName = contentType switch
            {
                0x14 => "ChangeCipherSpec",
                0x15 => "Alert",
                0x16 => "Handshake",
                0x17 => "ApplicationData",
                _ => $"Unknown(0x{contentType:X2})"
            };

            string versionName = tlsVersion switch
            {
                0x0300 => "SSL 3.0",
                0x0301 => "TLS 1.0",
                0x0302 => "TLS 1.1",
                0x0303 => "TLS 1.2",
                0x0304 => "TLS 1.3",
                _ => $"0x{tlsVersion:X4}"
            };

            // If this is a Handshake record, try to identify the handshake message type
            string handshakeDetail = "";
            if (contentType == 0x16 && pos + 5 < end)
            {
                byte hsType = payload[pos + 5];
                handshakeDetail = hsType switch
                {
                    0x01 => " (ClientHello)",
                    0x02 => " (ServerHello)",
                    0x0B => " (Certificate)",
                    0x0C => " (ServerKeyExchange)",
                    0x0D => " (CertificateRequest)",
                    0x0E => " (ServerHelloDone)",
                    0x10 => " (ClientKeyExchange)",
                    0x0F => " (CertificateVerify)",
                    0x14 => " (Finished)",
                    _ => $" (type 0x{hsType:X2})"
                };
            }

            yield return $"  TLS: {typeName}{handshakeDetail} | {versionName} | {recordLen} bytes";

            int advance = 5 + recordLen;
            if (pos + advance > end)
                break;
            pos += advance;
        }
    }

    private static string GetPreLoginOptionName(byte optionType) =>
        optionType switch
        {
            0x00 => "VERSION",
            0x01 => "ENCRYPTION",
            0x02 => "INSTOPT",
            0x03 => "THREADID",
            0x04 => "MARS",
            0x05 => "TRACEID",
            0x06 => "FEDAUTHREQUIRED",
            0x07 => "NONCEOPT",
            _ => $"UNKNOWN"
        };

    private static string GetEncryptionName(byte value) =>
        value switch
        {
            0x00 => "ENCRYPT_OFF",
            0x01 => "ENCRYPT_ON",
            0x02 => "ENCRYPT_NOT_SUP",
            0x03 => "ENCRYPT_REQ",
            0x04 => "ENCRYPT_CLIENT_CERT",
            _ => $"0x{value:X2}"
        };

    private static string GetFeatureIdName(byte featureId) =>
        featureId switch
        {
            0x01 => "SESSIONRECOVERY",
            0x02 => "FEDAUTH",
            0x04 => "COLUMNENCRYPTION",
            0x05 => "GLOBALTRANSACTIONS",
            0x08 => "AZURESQLSUPPORT",
            0x09 => "DATACLASSIFICATION",
            0x0A => "UTF8SUPPORT",
            0x0B => "SQLDNSCACHING",
            0x0D => "JSONSUPPORT",
            0x0E => "VECTORSUPPORT",
            0x0F => "ENHANCEDROUTINGSUPPORT",
            0x10 => "USERAGENT",
            _ => "UNKNOWN"
        };

    private static string GetEnvChangeDescription(byte changeType) =>
        changeType switch
        {
            1 => "Database",
            2 => "Language",
            3 => "CharacterSet",
            4 => "PacketSize",
            5 => "SortId",
            6 => "SortFlags",
            7 => "SqlCollation",
            8 => "BeginTransaction",
            9 => "CommitTransaction",
            10 => "RollbackTransaction",
            11 => "EnlistDTCTransaction",
            12 => "DefectTransaction",
            13 => "DatabaseMirroringPartner",
            15 => "PromoteTransaction",
            16 => "TransactionManagerAddress",
            17 => "TransactionEnded",
            18 => "ResetConnectionAck",
            19 => "UserInstance",
            20 => "Routing",
            _ => $"Type {changeType}"
        };
}
