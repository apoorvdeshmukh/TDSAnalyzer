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
    /// Decodes the 2-byte DONE/DONEPROC/DONEINPROC status bitfield into the
    /// spec-named flags from MS-TDS §2.2.7.5–7. Bits not named by the spec are
    /// preserved as raw hex so nothing is lost.
    /// </summary>
    private static string DescribeDoneStatus(ushort status)
    {
        if (status == 0x0000) return "DONE_FINAL";

        var parts = new List<string>(4);
        ushort known = 0;
        if ((status & 0x0001) != 0) { parts.Add("DONE_MORE");      known |= 0x0001; }
        if ((status & 0x0002) != 0) { parts.Add("DONE_ERROR");     known |= 0x0002; }
        if ((status & 0x0004) != 0) { parts.Add("DONE_INXACT");    known |= 0x0004; }
        if ((status & 0x0010) != 0) { parts.Add("DONE_COUNT");     known |= 0x0010; }
        if ((status & 0x0020) != 0) { parts.Add("DONE_ATTN");      known |= 0x0020; }
        if ((status & 0x0100) != 0) { parts.Add("DONE_SRVERROR");  known |= 0x0100; }

        ushort unknown = (ushort)(status & ~known);
        if (unknown != 0) parts.Add($"0x{unknown:X4}");
        return string.Join(" | ", parts);
    }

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
                // ── DONE / DONEPROC / DONEINPROC (fixed 12 bytes in TDS 7.2+) ─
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

                    if (pos + 12 <= end)
                    {
                        ushort status = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        ushort curCmd = (ushort)(payload[pos + 2] | (payload[pos + 3] << 8));
                        // DoneRowCount is 8 bytes in TDS 7.2+
                        long rowCount = BitConverter.ToInt64(payload, pos + 4);
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Status: 0x{status:X4} ({DescribeDoneStatus(status)}) | CurCmd: 0x{curCmd:X4} | RowCount: {rowCount}";
                        pos += 12;
                    }
                    else if (pos + 8 <= end)
                    {
                        // Fallback for older TDS versions with 4-byte rowcount
                        ushort status = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        ushort curCmd = (ushort)(payload[pos + 2] | (payload[pos + 3] << 8));
                        long rowCount = (uint)(payload[pos + 4] | (payload[pos + 5] << 8)
                            | (payload[pos + 6] << 16) | (payload[pos + 7] << 24));
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Status: 0x{status:X4} ({DescribeDoneStatus(status)}) | CurCmd: 0x{curCmd:X4} | RowCount: {rowCount}";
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
                    int bodyEnd = Math.Min(pos + tokenLen, end);
                    byte changeType = pos < bodyEnd ? payload[pos] : (byte)0;
                    string changeDesc = GetEnvChangeDescription(changeType);
                    int bodyPos = pos + 1; // past ChangeType byte
                    string detail = TryFormatEnvChangeBody(changeType, payload, bodyPos, bodyEnd);
                    string suffix = string.IsNullOrEmpty(detail) ? "" : $" | {detail}";
                    yield return $"  Token: {tokenName} (0x{token:X2}) | ChangeType: 0x{changeType:X2} ({changeDesc}) | Length: {tokenLen}{suffix}";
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
                        int progNameByteLen = progNameLen * 2;
                        if (pos + 6 + progNameByteLen <= pos + tokenLen)
                            progName = Encoding.Unicode.GetString(payload, pos + 6, progNameByteLen).TrimEnd('\0');

                        // After ProgName: MajorVer(1B) | MinorVer(1B) | BuildNumHi(1B) | BuildNumLo(1B)
                        string versionSuffix = "";
                        int verPos = pos + 6 + progNameByteLen;
                        if (verPos + 4 <= pos + tokenLen)
                        {
                            byte major = payload[verPos];
                            byte minor = payload[verPos + 1];
                            byte buildHi = payload[verPos + 2];
                            byte buildLo = payload[verPos + 3];
                            int build = (buildHi << 8) | buildLo;
                            versionSuffix = $" | Version: {major}.{minor}.{build}";
                        }

                        yield return $"  Token: {tokenName} (0x{token:X2}) | Interface: {(iface == 1 ? "SQL" : $"0x{iface:X2}")} | TDSVersion: 0x{tdsVersion:X8} | Server: {progName}{versionSuffix}";
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) — login acknowledged | Length: {tokenLen}";
                    }
                    pos += tokenLen;
                    break;
                }

                // ── RETURNVALUE (no length prefix — walk MS-TDS §2.2.7.18) ──
                // Shape: ParamOrdinal(2) + ParamName(B_VARCHAR) + Status(1) +
                //        UserType(4 in TDS 7.2+) + Flags(2) + TYPE_INFO + Value
                // TYPE_INFO + Value use the same encoding as an RPC parameter, so the
                // shared typed-value reader decodes them. If its type is unsupported we
                // can't find the next token boundary and must stop the stream.
                case TdsTokenType.ReturnValue:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort paramOrdinal = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;

                    if (pos >= end) { yield return $"  Token: {tokenName} (0x{token:X2}) | Ordinal: {paramOrdinal} [truncated]"; yield break; }
                    byte nameLen = payload[pos]; pos++;
                    string paramName = "";
                    if (nameLen > 0)
                    {
                        int nameByteLen = nameLen * 2;
                        if (pos + nameByteLen > end) { yield return $"  Token: {tokenName} (0x{token:X2}) | Ordinal: {paramOrdinal} [truncated]"; yield break; }
                        paramName = Encoding.Unicode.GetString(payload, pos, nameByteLen);
                        pos += nameByteLen;
                    }

                    if (pos >= end) { yield return $"  Token: {tokenName} (0x{token:X2}) | Ordinal: {paramOrdinal} | Name: {paramName} [truncated]"; yield break; }
                    byte rvStatus = payload[pos]; pos++;
                    string statusDesc = rvStatus switch
                    {
                        0x01 => "OUTPUT",
                        0x02 => "USERDEFINED",
                        _ => $"0x{rvStatus:X2}"
                    };

                    string displayName = string.IsNullOrEmpty(paramName)
                        ? "(unnamed)"
                        : (paramName.StartsWith('@') ? paramName : $"@{paramName}");

                    // Skip UserType(4) + Flags(2), then read TYPE_INFO + value on a local
                    // cursor so a failed read leaves `pos` untouched.
                    int valuePos = pos + 6;
                    RpcParam? returned = valuePos < end
                        ? TryReadTypedValue(payload, ref valuePos, end, displayName, rvStatus == 0x01, isDefault: false)
                        : null;
                    if (returned is null)
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) | Ordinal: {paramOrdinal} | Name: {displayName} | Status: {statusDesc} — value not decoded, stopping stream";
                        yield break;
                    }

                    pos = valuePos;
                    yield return $"  Token: {tokenName} (0x{token:X2}) | Ordinal: {paramOrdinal} | Name: {displayName} | Status: {statusDesc} | Type: {returned.TypeName} | Value: {returned.DisplayValue}";
                    break;
                }

                // ── ORDER (variable-length) ─────────────────────────────────
                case TdsTokenType.Order:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;

                    // Each ColNum is a 2-byte 1-based ordinal into the most
                    // recent COLMETADATA. Spec: MS-TDS §2.2.7.18.
                    int bodyEnd = Math.Min(pos + tokenLen, end);
                    var ordinals = new List<string>(tokenLen / 2);
                    int p = pos;
                    while (p + 2 <= bodyEnd)
                    {
                        ushort ordinal = (ushort)(payload[p] | (payload[p + 1] << 8));
                        p += 2;
                        string label;
                        if (currentColumns is not null && ordinal >= 1 && ordinal <= currentColumns.Count)
                        {
                            string colName = currentColumns[ordinal - 1].Name;
                            label = string.IsNullOrEmpty(colName) ? $"col[{ordinal}]" : $"col[{ordinal}] {colName}";
                        }
                        else
                        {
                            label = $"col[{ordinal}]";
                        }
                        ordinals.Add(label);
                    }

                    string orderBy = ordinals.Count > 0 ? " | OrderBy: " + string.Join(", ", ordinals) : "";
                    yield return $"  Token: {tokenName} (0x{token:X2}) | Length: {tokenLen}{orderBy}";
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
                        int dataEnd = Math.Min(pos + (int)dataLen, end);
                        string featureDetail = TryFormatFeatureExtAckData(featureId, payload, pos, dataEnd);
                        string detailSuffix = string.IsNullOrEmpty(featureDetail) ? "" : $" | {featureDetail}";
                        yield return $"    Feature: {featureName} (0x{featureId:X2}) | DataLength: {dataLen}{detailSuffix}";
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
                            c.TypeByte == 0xF5 ? $"{c.Name} (0x{c.TypeByte:X2} {c.TypeName})"
                            : c.Precision > 0 ? $"{c.Name} (0x{c.TypeByte:X2} {c.TypeName}({c.Precision},{c.Scale}))"
                            : c.MaxLength > 0 && c.MaxLength != 0xFFFF ? $"{c.Name} (0x{c.TypeByte:X2} {c.TypeName}({c.MaxLength}))"
                            : (c.MaxLength == 0xFFFF || c.MaxLength == -1) && c.TypeByte != 0xF4 ? $"{c.Name} (0x{c.TypeByte:X2} {c.TypeName}(max))"
                            : $"{c.Name} (0x{c.TypeByte:X2} {c.TypeName})");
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
                    // MS-TDS §2.2.7.4: no length prefix; remainder of stream cannot be
                    // safely skipped without walking the entire structure.
                    yield return $"  Token: {tokenName} (0x{token:X2}) — sensitivity classification data (not decoded; remainder of stream skipped)";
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
    /// Extracts the ENCRYPTION option value (token 0x01) from a PreLogin option list.
    /// Returns false if the payload is not an option list or has no ENCRYPTION option.
    /// </summary>
    public static bool TryGetPreLoginEncryption(byte[] payload, int offset, int length, out byte value)
    {
        value = 0;
        int end = offset + length;
        int pos = offset;
        while (pos < end)
        {
            byte optionType = payload[pos];
            if (optionType == 0xFF || optionType > 0x07 || pos + 5 > end)
                return false;

            ushort dataOffset = (ushort)((payload[pos + 1] << 8) | payload[pos + 2]);
            ushort dataLength = (ushort)((payload[pos + 3] << 8) | payload[pos + 4]);
            if (optionType == 0x01 && dataLength >= 1 && dataOffset + dataLength <= length)
            {
                value = payload[offset + dataOffset];
                return true;
            }
            pos += 5;
        }
        return false;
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
        bool cipherSpecChanged = false;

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

            // Handshake records that follow ChangeCipherSpec on the same side are
            // encrypted (the Finished message), so the byte at offset 5 is ciphertext
            // — not a handshake type. Suppress the bogus "(type 0x??)" decode.
            string handshakeDetail = "";
            if (contentType == 0x16)
            {
                if (cipherSpecChanged)
                {
                    handshakeDetail = " (encrypted, likely Finished)";
                }
                else if (pos + 5 < end)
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
            }

            yield return $"  TLS: {typeName}{handshakeDetail} | {versionName} | {recordLen} bytes";

            if (contentType == 0x14)
                cipherSpecChanged = true;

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

    /// <summary>
    /// Reads an ENVCHANGE token body (after ChangeType) and returns a human-readable
    /// rendering of the new/old values for the well-known subtypes. The body shape
    /// is <c>NewValue OldValue</c> where each side is encoded per subtype.
    /// Returns an empty string when the subtype is not understood.
    /// </summary>
    private static string TryFormatEnvChangeBody(byte changeType, byte[] payload, int pos, int end)
    {
        try
        {
            switch (changeType)
            {
                // B_VARCHAR new + B_VARCHAR old
                case 1:   // Database
                case 2:   // Language
                case 3:   // CharacterSet
                case 4:   // PacketSize
                case 5:   // SortId
                case 6:   // SortFlags
                case 13:  // DatabaseMirroringPartner
                case 19:  // UserInstance
                {
                    string? newVal = ReadBVarChar(payload, ref pos, end);
                    string? oldVal = ReadBVarChar(payload, ref pos, end);
                    if (newVal is null) return "";
                    return $"New: '{newVal}' | Old: '{oldVal ?? ""}'";
                }

                // BYTELEN new + BYTELEN old (binary)
                case 7:   // SqlCollation (5 bytes each)
                case 8:   // BeginTransaction (8-byte XactID)
                case 9:   // CommitTransaction
                case 10:  // RollbackTransaction
                case 11:  // EnlistDTCTransaction
                case 12:  // DefectTransaction
                case 15:  // PromoteTransaction
                case 16:  // TransactionManagerAddress
                case 17:  // TransactionEnded
                case 18:  // ResetConnectionAck (typically empty)
                {
                    byte[]? newVal = ReadBVarBin(payload, ref pos, end);
                    byte[]? oldVal = ReadBVarBin(payload, ref pos, end);
                    string newHex = newVal is null ? "" : (newVal.Length == 0 ? "(empty)" : FormatHex(newVal, 0, newVal.Length, 32));
                    string oldHex = oldVal is null ? "" : (oldVal.Length == 0 ? "(empty)" : FormatHex(oldVal, 0, oldVal.Length, 32));
                    return $"New: {newHex} | Old: {oldHex}";
                }

                // Routing — special: USHORT length + (BYTE protocol + USHORT port + US_VARCHAR server) + USHORT oldLen + old bytes
                case 20:
                {
                    if (pos + 2 > end) return "";
                    ushort routingDataLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    int routingEnd = pos + routingDataLen;
                    if (routingEnd > end || pos + 3 > routingEnd) return "";
                    byte protocol = payload[pos]; pos++;
                    ushort port = (ushort)(payload[pos] | (payload[pos + 1] << 8)); pos += 2;
                    if (pos + 2 > routingEnd) return $"Protocol: {protocol} | Port: {port}";
                    ushort serverCharLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    int serverByteLen = serverCharLen * 2;
                    string server = "";
                    if (pos + serverByteLen <= routingEnd)
                    {
                        server = Encoding.Unicode.GetString(payload, pos, serverByteLen);
                    }
                    return $"Protocol: {protocol} | Port: {port} | Server: '{server}'";
                }

                default:
                    return "";
            }
        }
        catch
        {
            return "";
        }
    }

    /// <summary>
    /// Reads a B_VARCHAR (1-byte char count + UTF-16LE chars). Advances <paramref name="pos"/>.
    /// Returns <c>null</c> when the buffer is truncated.
    /// </summary>
    private static string? ReadBVarChar(byte[] payload, ref int pos, int end)
    {
        if (pos >= end) return null;
        byte charLen = payload[pos]; pos++;
        int byteLen = charLen * 2;
        if (pos + byteLen > end) return null;
        string s = charLen > 0 ? Encoding.Unicode.GetString(payload, pos, byteLen) : "";
        pos += byteLen;
        return s;
    }

    /// <summary>
    /// Reads a BYTELEN-prefixed byte string (1-byte length + bytes). Advances <paramref name="pos"/>.
    /// Returns <c>null</c> when the buffer is truncated.
    /// </summary>
    private static byte[]? ReadBVarBin(byte[] payload, ref int pos, int end)
    {
        if (pos >= end) return null;
        byte len = payload[pos]; pos++;
        if (pos + len > end) return null;
        byte[] result = new byte[len];
        Array.Copy(payload, pos, result, 0, len);
        pos += len;
        return result;
    }

    /// <summary>
    /// Renders the first-byte payload of a FEATUREEXTACK feature ack for the common
    /// boolean/version-style features so the log shows what the server enabled.
    /// </summary>
    private static string TryFormatFeatureExtAckData(byte featureId, byte[] payload, int pos, int end)
    {
        if (pos >= end) return "";
        byte first = payload[pos];
        switch (featureId)
        {
            case 0x04: // COLUMNENCRYPTION
                return $"Version: {first}";
            case 0x05: // GLOBALTRANSACTIONS
                return $"Flags: 0x{first:X2}";
            case 0x08: // AZURESQLSUPPORT
                return $"Flags: 0x{first:X2}";
            case 0x09: // DATACLASSIFICATION
            {
                string s = $"Version: {first}";
                if (pos + 1 < end) s += $" | Enabled: {payload[pos + 1]}";
                return s;
            }
            case 0x0A: // UTF8SUPPORT
                return $"Enabled: {first}";
            case 0x0B: // SQLDNSCACHING
                return $"Enabled: {first}";
            case 0x0D: // JSONSUPPORT
                return $"Version: {first}";
            case 0x0E: // VECTORSUPPORT
                return $"Version: {first}";
            case 0x0F: // ENHANCEDROUTINGSUPPORT
                return $"Version: {first}";
            default:
                return "";
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    //  RPC Request (0x03) parsing
    // ═══════════════════════════════════════════════════════════════════

    /// <summary>
    /// Parses an RPC Request packet payload and returns human-readable descriptions.
    /// Extracts the procedure name, all parameters with names/types/values, and
    /// highlights the SQL text for well-known procs (sp_executesql, sp_prepare, etc.).
    /// </summary>
    public static IEnumerable<string> ParseRpcRequest(byte[] buffer, int offset, int length)
    {
        int pos = offset;
        int end = offset + length;

        // Skip ALL_HEADERS (same as SQL Batch — 4-byte TotalLength including itself)
        if (end - pos >= 4)
        {
            uint totalHeaderLength = (uint)(buffer[pos] | (buffer[pos + 1] << 8)
                | (buffer[pos + 2] << 16) | (buffer[pos + 3] << 24));
            if (totalHeaderLength >= 4 && totalHeaderLength <= (uint)length)
                pos += (int)totalHeaderLength;
        }

        // Parse RPCs in the batch
        int rpcIndex = 0;
        while (pos + 2 <= end)
        {
            // ── NameLenProcID ───────────────────────────────────────────
            ushort nameOrFlag = ReadUInt16(buffer, ref pos, end);
            string procName;
            ushort procId = 0;

            if (nameOrFlag == 0xFFFF)
            {
                if (pos + 2 > end) { yield return "  RPC: [truncated]"; yield break; }
                procId = ReadUInt16(buffer, ref pos, end);
                procName = GetWellKnownRpcName(procId);
            }
            else
            {
                int byteLen = nameOrFlag * 2;
                if (pos + byteLen > end) { yield return "  RPC: [truncated]"; yield break; }
                procName = Encoding.Unicode.GetString(buffer, pos, byteLen);
                pos += byteLen;
            }

            // ── OptionFlags (2 bytes) ───────────────────────────────────
            if (pos + 2 > end) { yield return $"  RPC: {procName}"; yield break; }
            ushort optionFlags = ReadUInt16(buffer, ref pos, end);

            // ── Read ALL parameters ─────────────────────────────────────
            var allParams = new List<RpcParam>();
            while (pos < end)
            {
                var p = TryReadRpcParam(buffer, ref pos, end);
                if (p is null) break;
                allParams.Add(p);
            }

            // ── Build header line with SQL text / handle for known procs ──
            string? sqlText = null;
            int? handleValue = null;
            switch (procId)
            {
                case 10: // sp_executesql: param0=@stmt
                    sqlText = allParams.Count > 0 ? allParams[0].StringValue : null;
                    break;
                case 11: // sp_prepare: param0=@handle, param1=@params, param2=@stmt
                case 13: // sp_prepexec: same layout
                    handleValue = allParams.Count > 0 ? allParams[0].IntValue : null;
                    sqlText = allParams.Count > 2 ? allParams[2].StringValue : null;
                    break;
                case 12: // sp_execute: param0=@handle
                case 15: // sp_unprepare: param0=@handle
                    handleValue = allParams.Count > 0 ? allParams[0].IntValue : null;
                    break;
            }

            var header = new StringBuilder($"  RPC: {procName}");
            if (handleValue.HasValue)
                header.Append($" | Handle: {handleValue.Value}");
            yield return header.ToString();
            if (sqlText is not null)
                yield return $"  SQL: {sqlText}";

            // ── Emit all parameters ─────────────────────────────────────
            foreach (var p in allParams)
            {
                string flags = "";
                if (p.IsOutput) flags += " OUTPUT";
                if (p.IsDefault) flags += " DEFAULT";
                string name = p.Name.Length > 0
                    ? (p.Name.StartsWith('@') ? p.Name : $"@{p.Name}")
                    : "(unnamed)";
                yield return $"    {name} {p.TypeName}{flags} = {p.DisplayValue}";
            }

            rpcIndex++;
            // Cannot reliably find next RPC boundary once params are exhausted, so stop
            break;
        }

        if (rpcIndex == 0)
            yield return $"  RPC Request payload: {length} bytes [could not parse]";
    }

    /// <summary>
    /// Reads a single RPC parameter: name, status flags, TYPE_INFO, and value.
    /// Returns null when the buffer is exhausted or a type is unrecognized.
    /// </summary>
    private static RpcParam? TryReadRpcParam(byte[] buffer, ref int pos, int end)
    {
        if (pos >= end) return null;

        // ── Parameter name (B_VARCHAR: 1-byte char count + UTF-16LE) ──
        byte nameLen = buffer[pos]; pos++;
        if (pos + nameLen * 2 > end) return null;
        string name = nameLen > 0
            ? Encoding.Unicode.GetString(buffer, pos, nameLen * 2)
            : "";
        pos += nameLen * 2;

        // ── StatusFlags (1 byte) ────────────────────────────────────
        if (pos >= end) return null;
        byte statusFlags = buffer[pos]; pos++;
        bool isOutput = (statusFlags & 0x01) != 0;
        bool isDefault = (statusFlags & 0x02) != 0;

        return TryReadTypedValue(buffer, ref pos, end, name, isOutput, isDefault);
    }

    /// <summary>
    /// Reads TYPE_INFO + value, the encoding shared by RPC parameters and RETURNVALUE tokens,
    /// and labels the result with the given name and flags.
    /// Returns null when the buffer is exhausted or a type is unrecognized; <paramref name="pos"/>
    /// is then left partially advanced.
    /// </summary>
    private static RpcParam? TryReadTypedValue(byte[] buffer, ref int pos, int end, string name, bool isOutput, bool isDefault)
    {
        // ── TYPE_INFO + value ───────────────────────────────────────
        if (pos >= end) return null;
        byte typeId = buffer[pos]; pos++;

        switch (typeId)
        {
            // ── INTNTYPE (0x26) ──
            case 0x26:
            {
                if (pos >= end) return null;
                byte maxLength = buffer[pos]; pos++;
                string typeName = maxLength switch { 8 => "bigint", 4 => "int", 2 => "smallint", 1 => "tinyint", _ => $"int({maxLength})" };
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0)
                    return new RpcParam(name, typeName, "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                string display; int? intVal = null;
                if (actualLen == 8)
                {
                    long v = BitConverter.ToInt64(buffer, pos);
                    display = v.ToString(); intVal = (int)v;
                }
                else if (actualLen == 4)
                {
                    int v = BitConverter.ToInt32(buffer, pos);
                    display = v.ToString(); intVal = v;
                }
                else if (actualLen == 2)
                {
                    short v = BitConverter.ToInt16(buffer, pos);
                    display = v.ToString(); intVal = v;
                }
                else { display = buffer[pos].ToString(); intVal = buffer[pos]; }
                pos += actualLen;
                return new RpcParam(name, typeName, display, null, intVal, isOutput, isDefault);
            }

            // ── BITNTYPE (0x68) ──
            case 0x68:
            {
                if (pos >= end) return null;
                pos++; // maxLen
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, "bit", "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                string display = buffer[pos] == 0 ? "0" : "1";
                pos += actualLen;
                return new RpcParam(name, "bit", display, null, null, isOutput, isDefault);
            }

            // ── FLTNTYPE (0x6D) ──
            case 0x6D:
            {
                if (pos >= end) return null;
                byte maxLen = buffer[pos]; pos++;
                string typeName = maxLen == 4 ? "real" : "float";
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, typeName, "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                string display = actualLen == 4
                    ? BitConverter.ToSingle(buffer, pos).ToString("G")
                    : BitConverter.ToDouble(buffer, pos).ToString("G");
                pos += actualLen;
                return new RpcParam(name, typeName, display, null, null, isOutput, isDefault);
            }

            // ── MONEYNTYPE (0x6E) ──
            case 0x6E:
            {
                if (pos >= end) return null;
                byte maxLen = buffer[pos]; pos++;
                string typeName = maxLen == 4 ? "smallmoney" : "money";
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, typeName, "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                pos += actualLen;
                return new RpcParam(name, typeName, $"({actualLen} bytes)", null, null, isOutput, isDefault);
            }

            // ── DATETIMNTYPE (0x6F) ──
            case 0x6F:
            {
                if (pos >= end) return null;
                byte maxLen = buffer[pos]; pos++;
                string typeName = maxLen == 4 ? "smalldatetime" : "datetime";
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, typeName, "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                pos += actualLen;
                return new RpcParam(name, typeName, $"({actualLen} bytes)", null, null, isOutput, isDefault);
            }

            // ── GUIDTYPE (0x24) ──
            case 0x24:
            {
                if (pos >= end) return null;
                pos++; // maxLen (always 16)
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, "uniqueidentifier", "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                string display = actualLen == 16
                    ? new Guid(buffer.AsSpan(pos, 16)).ToString()
                    : FormatHex(buffer, pos, actualLen, 32);
                pos += actualLen;
                return new RpcParam(name, "uniqueidentifier", display, null, null, isOutput, isDefault);
            }

            // ── DECIMALNTYPE (0x6A) / NUMERICNTYPE (0x6C) ──
            case 0x6A: case 0x6C:
            {
                if (pos + 3 > end) return null;
                byte maxLen = buffer[pos]; pos++;
                byte precision = buffer[pos]; pos++;
                byte scale = buffer[pos]; pos++;
                string typeName = typeId == 0x6A ? $"decimal({precision},{scale})" : $"numeric({precision},{scale})";
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, typeName, "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                string display = DecodeDecimal(buffer, pos, actualLen, scale);
                pos += actualLen;
                return new RpcParam(name, typeName, display, null, null, isOutput, isDefault);
            }

            // ── NVARCHARTYPE (0xE7) ──
            case 0xE7:
            {
                var (typeName, strVal) = ReadNVarCharFull(buffer, ref pos, end);
                if (typeName is null) return null;
                string display = strVal is null ? "NULL" : $"'{Truncate(strVal, 200)}'";
                return new RpcParam(name, typeName, display, strVal, null, isOutput, isDefault);
            }

            // ── BIGVARCHARTYPE (0xA7) ──
            case 0xA7:
            {
                if (pos + 7 > end) return null;
                ushort maxLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
                pos += 2 + 5; // maxLen + collation
                string typeName = maxLen == 0xFFFF ? "varchar(max)" : $"varchar({maxLen})";
                var (strVal, byteCount) = ReadVarCharValue(buffer, ref pos, end, maxLen);
                string display = strVal is null ? "NULL" : $"'{Truncate(strVal, 200)}'";
                return new RpcParam(name, typeName, display, strVal, null, isOutput, isDefault);
            }

            // ── BIGVARBINARYTYPE (0xA5) / BIGBINARYTYPE (0xAD) ──
            // TYPE_INFO: 2-byte maxLen, no collation. Value: 2-byte length (0xFFFF = NULL), or PLP for varbinary(max).
            case 0xA5: case 0xAD:
            {
                if (pos + 2 > end) return null;
                ushort maxLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
                pos += 2;
                string typeName = typeId == 0xAD ? $"binary({maxLen})"
                    : maxLen == 0xFFFF ? "varbinary(max)" : $"varbinary({maxLen})";
                var (bytes, byteCount) = ReadVarBinaryValue(buffer, ref pos, end, maxLen);
                string display = bytes is null
                    ? "NULL"
                    : $"{FormatHex(bytes, 0, bytes.Length, 64)} ({bytes.Length} bytes)";
                return new RpcParam(name, typeName, display, null, null, isOutput, isDefault);
            }

            // ── XMLTYPE (0xF1) ──
            case 0xF1:
            {
                if (pos >= end) return null;
                byte hasSchema = buffer[pos]; pos++;
                if (hasSchema != 0)
                {
                    if (!SkipBVarChar(buffer, ref pos, end)) return null;
                    if (!SkipBVarChar(buffer, ref pos, end)) return null;
                    if (!SkipUShortVarChar(buffer, ref pos, end)) return null;
                }
                var (strVal, _) = ReadPlpAsString(buffer, ref pos, end);
                string display = strVal is null ? "NULL" : $"'{Truncate(strVal, 200)}'";
                return new RpcParam(name, "xml", display, strVal, null, isOutput, isDefault);
            }

            // ── Fixed-length types ──────────────────────────────────
            case 0x30: // TINYINT
            {
                if (pos + 1 > end) return null;
                string display = buffer[pos].ToString();
                pos += 1;
                return new RpcParam(name, "tinyint", display, null, buffer[pos - 1], isOutput, isDefault);
            }
            case 0x32: // BIT
            {
                if (pos + 1 > end) return null;
                string display = buffer[pos] == 0 ? "0" : "1";
                pos += 1;
                return new RpcParam(name, "bit", display, null, null, isOutput, isDefault);
            }
            case 0x34: // SMALLINT
            {
                if (pos + 2 > end) return null;
                short v = BitConverter.ToInt16(buffer, pos);
                pos += 2;
                return new RpcParam(name, "smallint", v.ToString(), null, v, isOutput, isDefault);
            }
            case 0x38: // INT
            {
                if (pos + 4 > end) return null;
                int v = BitConverter.ToInt32(buffer, pos);
                pos += 4;
                return new RpcParam(name, "int", v.ToString(), null, v, isOutput, isDefault);
            }
            case 0x3B: // REAL (FLT4)
            {
                if (pos + 4 > end) return null;
                float v = BitConverter.ToSingle(buffer, pos);
                pos += 4;
                return new RpcParam(name, "real", v.ToString("G"), null, null, isOutput, isDefault);
            }
            case 0x3C: // SMALLMONEY
            {
                if (pos + 4 > end) return null;
                pos += 4;
                return new RpcParam(name, "smallmoney", "(4 bytes)", null, null, isOutput, isDefault);
            }
            case 0x3D: // DATETIME
            {
                if (pos + 8 > end) return null;
                pos += 8;
                return new RpcParam(name, "datetime", "(8 bytes)", null, null, isOutput, isDefault);
            }
            case 0x3E: // FLOAT (FLT8)
            {
                if (pos + 8 > end) return null;
                double v = BitConverter.ToDouble(buffer, pos);
                pos += 8;
                return new RpcParam(name, "float", v.ToString("G"), null, null, isOutput, isDefault);
            }
            case 0x7A: // MONEY
            {
                if (pos + 8 > end) return null;
                pos += 8;
                return new RpcParam(name, "money", "(8 bytes)", null, null, isOutput, isDefault);
            }
            case 0x7F: // BIGINT
            {
                if (pos + 8 > end) return null;
                long v = BitConverter.ToInt64(buffer, pos);
                pos += 8;
                return new RpcParam(name, "bigint", v.ToString(), null, null, isOutput, isDefault);
            }

            // ── DATE (0x28) ──
            case 0x28:
            {
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, "date", "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                pos += actualLen;
                return new RpcParam(name, "date", $"({actualLen} bytes)", null, null, isOutput, isDefault);
            }
            // ── TIME (0x29), DATETIME2 (0x2A), DATETIMEOFFSET (0x2B) ──
            case 0x29: case 0x2A: case 0x2B:
            {
                if (pos >= end) return null;
                byte scale = buffer[pos]; pos++;
                string typeName = typeId switch { 0x29 => $"time({scale})", 0x2A => $"datetime2({scale})", _ => $"datetimeoffset({scale})" };
                if (pos >= end) return null;
                byte actualLen = buffer[pos]; pos++;
                if (actualLen == 0) return new RpcParam(name, typeName, "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                pos += actualLen;
                return new RpcParam(name, typeName, $"({actualLen} bytes)", null, null, isOutput, isDefault);
            }

            // ── NCHARTYPE (0xEF) — fixed-width Unicode ──
            case 0xEF:
            {
                var (typeName, strVal) = ReadNVarCharFull(buffer, ref pos, end);
                if (typeName is null) return null;
                typeName = typeName.Replace("nvarchar", "nchar");
                string display = strVal is null ? "NULL" : $"'{Truncate(strVal, 200)}'";
                return new RpcParam(name, typeName, display, strVal, null, isOutput, isDefault);
            }

            // ── BIGCHARTYPE (0xAF) — fixed-width ANSI; TYPE_INFO: 2-byte maxLen + 5-byte collation ──
            case 0xAF:
            {
                if (pos + 7 > end) return null;
                ushort maxLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
                pos += 2 + 5; // maxLen + collation
                string typeName = $"char({maxLen})";
                var (strVal, _) = ReadVarCharValue(buffer, ref pos, end, maxLen);
                string display = strVal is null ? "NULL" : $"'{Truncate(strVal, 200)}'";
                return new RpcParam(name, typeName, display, strVal, null, isOutput, isDefault);
            }

            // ── VECTORTYPE (0xF5) — SQL Server vector type ──
            // TYPE_INFO: 2-byte maxLen (bytes: 8 + dimensions × elementSize, NOT dimensions) + 1 byte element type
            // Value: 2-byte actualLen + data
            // Vector header (8 bytes): magic(0xA9) + version(0x01) + dimensions(2 LE) + elementType(1) + reserved(3)
            // Followed by dimensions × elementSize raw bytes
            case 0xF5:
            {
                if (pos + 3 > end) return null;
                ushort maxLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
                pos += 2;
                byte vectorElementType = buffer[pos]; pos++;
                // Value: 2-byte actual length + data
                if (pos + 2 > end) return null;
                ushort actualLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
                pos += 2;
                string declaredType = TdsColumnParser.FormatVectorType(maxLen, vectorElementType);
                if (actualLen == 0xFFFF)
                    return new RpcParam(name, declaredType, "NULL", null, null, isOutput, isDefault);
                if (pos + actualLen > end) return null;
                string display;
                string typeName = declaredType;
                if (actualLen >= 8 && buffer[pos] == 0xA9) // validate magic number
                {
                    ushort dimensions = (ushort)(buffer[pos + 2] | (buffer[pos + 3] << 8));
                    typeName = buffer[pos + 4] == 0x01 ? $"vector({dimensions}, float16)" : $"vector({dimensions})";
                    display = TdsColumnParser.DecodeVectorValue(buffer, pos, actualLen);
                }
                else
                {
                    display = FormatHex(buffer, pos, actualLen, 64);
                }
                pos += actualLen;
                return new RpcParam(name, typeName, display, null, null, isOutput, isDefault);
            }

            // ── IMAGE (0x22) / TEXT (0x23) / NTEXT (0x63) — legacy LOB types ──
            case 0x22: case 0x23: case 0x63:
            {
                // These have complex TEXT_PTR structures; skip as opaque
                return null;
            }

            // ── JSONTYPE (0xF4) — JSON PLP type (UTF-8) ──
            // TYPE_INFO: just the type byte (no additional metadata)
            // Value: PLP encoding (8-byte total length + 4-byte chunks + zero terminator)
            case 0xF4:
            {
                // No additional TYPE_INFO bytes for JSON
                // Read PLP value
                if (pos + 8 > end) return null;
                ulong plpLen = BitConverter.ToUInt64(buffer, pos);
                pos += 8;
                if (plpLen == 0xFFFFFFFFFFFFFFFF)
                    return new RpcParam(name, "json", "NULL", null, null, isOutput, isDefault);
                var plpData = new List<byte>();
                while (pos + 4 <= end)
                {
                    uint chunkLen = BitConverter.ToUInt32(buffer, pos);
                    pos += 4;
                    if (chunkLen == 0) break;
                    if (pos + (int)chunkLen > end) return null;
                    for (int c = 0; c < (int)chunkLen; c++)
                        plpData.Add(buffer[pos + c]);
                    pos += (int)chunkLen;
                }
                string jsonStr = System.Text.Encoding.UTF8.GetString(plpData.ToArray());
                string display = jsonStr.Length > 200 ? $"'{jsonStr[..200]}...'" : $"'{jsonStr}'";
                return new RpcParam(name, "json", display, jsonStr, null, isOutput, isDefault);
            }

            default:
                return null;
        }
    }

    // ── RPC value-reading helpers ────────────────────────────────────

    /// <summary>Reads NVARCHAR type info + value, returns (typeName, stringValue).</summary>
    private static (string? TypeName, string? StringValue) ReadNVarCharFull(byte[] buffer, ref int pos, int end)
    {
        if (pos + 7 > end) return (null, null);
        ushort maxLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
        pos += 2;
        pos += 5; // collation
        string typeName = maxLen == 0xFFFF ? "nvarchar(max)" : $"nvarchar({maxLen / 2})";

        if (maxLen == 0xFFFF)
        {
            // PLP format
            if (pos + 8 > end) return (typeName, null);
            ulong totalLen = BitConverter.ToUInt64(buffer, pos);
            pos += 8;
            if (totalLen == 0xFFFFFFFFFFFFFFFE) return (typeName, null); // NULL sentinel
            if (totalLen == 0) return (typeName, ""); // empty

            var sb = new StringBuilder();
            while (pos + 4 <= end)
            {
                uint chunkLen = (uint)(buffer[pos] | (buffer[pos + 1] << 8)
                    | (buffer[pos + 2] << 16) | (buffer[pos + 3] << 24));
                pos += 4;
                if (chunkLen == 0) break;
                if (pos + (int)chunkLen > end) break;
                sb.Append(Encoding.Unicode.GetString(buffer, pos, (int)chunkLen));
                pos += (int)chunkLen;
            }
            return (typeName, sb.ToString());
        }
        else
        {
            if (pos + 2 > end) return (typeName, null);
            ushort actualLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
            pos += 2;
            if (actualLen == 0xFFFF) return (typeName, null); // NULL
            if (pos + actualLen > end) return (typeName, null);
            string result = Encoding.Unicode.GetString(buffer, pos, actualLen);
            pos += actualLen;
            return (typeName, result);
        }
    }

    /// <summary>Reads VARCHAR value (ANSI), returns (string, byteCount).</summary>
    private static (string? Value, int ByteCount) ReadVarCharValue(byte[] buffer, ref int pos, int end, ushort maxLen)
    {
        if (maxLen == 0xFFFF)
        {
            var (str, _) = ReadPlpAsString(buffer, ref pos, end);
            return (str, 0);
        }
        if (pos + 2 > end) return (null, 0);
        ushort actualLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
        pos += 2;
        if (actualLen == 0xFFFF) return (null, 0); // NULL
        if (pos + actualLen > end) return (null, 0);
        string result = Encoding.ASCII.GetString(buffer, pos, actualLen);
        pos += actualLen;
        return (result, actualLen);
    }

    /// <summary>Reads VARBINARY value, returns (byte[], byteCount).</summary>
    private static (byte[]? Value, int ByteCount) ReadVarBinaryValue(byte[] buffer, ref int pos, int end, ushort maxLen)
    {
        if (maxLen == 0xFFFF)
        {
            return ReadPlpAsBytes(buffer, ref pos, end);
        }
        if (pos + 2 > end) return (null, 0);
        ushort actualLen = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
        pos += 2;
        if (actualLen == 0xFFFF) return (null, 0); // NULL
        if (pos + actualLen > end) return (null, 0);
        byte[] result = new byte[actualLen];
        Buffer.BlockCopy(buffer, pos, result, 0, actualLen);
        pos += actualLen;
        return (result, actualLen);
    }

    /// <summary>Reads a PLP stream and returns its contents as a UTF-16LE string.</summary>
    private static (string? Value, int ByteCount) ReadPlpAsString(byte[] buffer, ref int pos, int end)
    {
        if (pos + 8 > end) return (null, 0);
        ulong totalLen = BitConverter.ToUInt64(buffer, pos);
        pos += 8;
        if (totalLen == 0xFFFFFFFFFFFFFFFE) return (null, 0);
        if (totalLen == 0) return ("", 0);

        var sb = new StringBuilder();
        int byteCount = 0;
        while (pos + 4 <= end)
        {
            uint chunkLen = (uint)(buffer[pos] | (buffer[pos + 1] << 8)
                | (buffer[pos + 2] << 16) | (buffer[pos + 3] << 24));
            pos += 4;
            if (chunkLen == 0) break;
            if (pos + (int)chunkLen > end) break;
            sb.Append(Encoding.Unicode.GetString(buffer, pos, (int)chunkLen));
            byteCount += (int)chunkLen;
            pos += (int)chunkLen;
        }
        return (sb.ToString(), byteCount);
    }

    /// <summary>Reads a PLP stream and returns its contents as a byte array.</summary>
    private static (byte[]? Value, int ByteCount) ReadPlpAsBytes(byte[] buffer, ref int pos, int end)
    {
        if (pos + 8 > end) return (null, 0);
        ulong totalLen = BitConverter.ToUInt64(buffer, pos);
        pos += 8;
        if (totalLen == 0xFFFFFFFFFFFFFFFE) return (null, 0);
        if (totalLen == 0) return (Array.Empty<byte>(), 0);

        using var ms = new MemoryStream();
        while (pos + 4 <= end)
        {
            uint chunkLen = (uint)(buffer[pos] | (buffer[pos + 1] << 8)
                | (buffer[pos + 2] << 16) | (buffer[pos + 3] << 24));
            pos += 4;
            if (chunkLen == 0) break;
            if (pos + (int)chunkLen > end) break;
            ms.Write(buffer, pos, (int)chunkLen);
            pos += (int)chunkLen;
        }
        byte[] result = ms.ToArray();
        return (result, result.Length);
    }

    /// <summary>Decodes a SQL DECIMAL/NUMERIC value from its binary TDS representation.</summary>
    private static string DecodeDecimal(byte[] buffer, int pos, int actualLen, byte scale)
    {
        if (actualLen < 1) return "(0 bytes)";
        byte sign = buffer[pos]; // 0 = negative, 1 = positive
        int dataLen = actualLen - 1;
        if (dataLen <= 0) return "0";

        // Read the integer value (little-endian, up to 16 bytes = 128 bits)
        // Use decimal for up to 12 bytes, fall back to string for larger
        if (dataLen <= 12)
        {
            decimal intPart = 0;
            decimal multiplier = 1;
            for (int i = 0; i < dataLen; i++)
            {
                intPart += buffer[pos + 1 + i] * multiplier;
                multiplier *= 256;
            }
            for (int i = 0; i < scale; i++)
                intPart /= 10;
            if (sign == 0) intPart = -intPart;
            return intPart.ToString();
        }
        return FormatHex(buffer, pos, actualLen, 32);
    }

    private static string FormatHex(byte[] buffer, int offset, int length, int maxHexChars)
    {
        int show = Math.Min(length, maxHexChars / 2);
        var sb = new StringBuilder("0x", 2 + show * 2 + 5);
        for (int i = 0; i < show; i++)
            sb.Append(buffer[offset + i].ToString("X2"));
        if (show < length)
            sb.Append("...");
        return sb.ToString();
    }

    private static string Truncate(string s, int maxLen)
        => s.Length <= maxLen ? s : s[..maxLen] + "...";

    private static void SkipPlpValue(byte[] buffer, ref int pos, int end)
    {
        if (pos + 8 > end) return;
        ulong totalLen = BitConverter.ToUInt64(buffer, pos);
        pos += 8;
        if (totalLen == 0xFFFFFFFFFFFFFFFE || totalLen == 0) return;
        while (pos + 4 <= end)
        {
            uint chunkLen = (uint)(buffer[pos] | (buffer[pos + 1] << 8)
                | (buffer[pos + 2] << 16) | (buffer[pos + 3] << 24));
            pos += 4;
            if (chunkLen == 0) break;
            if (pos + (int)chunkLen > end) break;
            pos += (int)chunkLen;
        }
    }

    private static bool SkipBVarChar(byte[] buffer, ref int pos, int end)
    {
        if (pos >= end) return false;
        byte len = buffer[pos]; pos++;
        int byteLen = len * 2;
        if (pos + byteLen > end) return false;
        pos += byteLen;
        return true;
    }

    private static bool SkipUShortVarChar(byte[] buffer, ref int pos, int end)
    {
        if (pos + 2 > end) return false;
        ushort len = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
        pos += 2;
        int byteLen = len * 2;
        if (pos + byteLen > end) return false;
        pos += byteLen;
        return true;
    }

    private static ushort ReadUInt16(byte[] buffer, ref int pos, int end)
    {
        if (pos + 2 > end) return 0;
        ushort val = (ushort)(buffer[pos] | (buffer[pos + 1] << 8));
        pos += 2;
        return val;
    }

    private static string GetWellKnownRpcName(ushort procId) =>
        procId switch
        {
            1 => "sp_cursor",
            2 => "sp_cursoropen",
            3 => "sp_cursorprepare",
            4 => "sp_cursorexecute",
            5 => "sp_cursorunprepare",
            6 => "sp_cursorfetch",
            7 => "sp_cursoroption",
            8 => "sp_cursorclose",
            10 => "sp_executesql",
            11 => "sp_prepare",
            12 => "sp_execute",
            13 => "sp_prepexec",
            14 => "sp_prepexecrpc",
            15 => "sp_unprepare",
            _ => $"sp_unknown({procId})"
        };

    private sealed record RpcParam(
        string Name,
        string TypeName,
        string DisplayValue,
        string? StringValue,
        int? IntValue,
        bool IsOutput,
        bool IsDefault);
}
