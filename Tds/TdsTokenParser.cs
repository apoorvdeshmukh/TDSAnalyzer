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
    ///   - Fixed 8-byte: PROCID (legacy 4-byte DBID + 4-byte PROCID)
    ///   - Variable-length with 2-byte unsigned short prefix: most metadata/info tokens
    ///   - Special tokens (COLMETADATA, ROW, NBCROW, etc.) that need custom/context-dependent parsing
    /// </summary>
    public static TokenLengthClass GetLengthClass(byte token) =>
        token switch
        {
            // Fixed-length tokens (known fixed sizes)
            Done or DoneProc or DoneInProc or ReturnValue or AltMetadata => TokenLengthClass.Special,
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
            ColName or ColFmt or ResColSrcs
            or TabName or ColInfo or AltName or AltFmt
            or Order or Error or Info
            or LoginAck or AltControl or EnvChange
            or Sspi => TokenLengthClass.UShortLength,
            SessionState or FedAuthInfo => TokenLengthClass.UIntLength,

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
    UIntLength,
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
    public static IEnumerable<string> ParseTabularResult(byte[] payload, int offset, int length, TdsSession? session = null)
    {
        int end = offset + length;
        int pos = offset;
        List<ColumnInfo>? currentColumns = null;
        Dictionary<ushort, List<ColumnInfo>>? alternates = null;
        int classificationVersion = session?.ClassificationVersion ?? 0;
        List<string?[]> pendingRows = new();

        while (pos < end)
        {
            int detailIndex = session?.DetailCount ?? 0;
            int tokenStart = pos;
            List<ColumnInfo>? alternate = null;
            string?[]? row = null;
            ulong? validCount = null;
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

                    int width = session?.Legacy == true ? 8 : 12;
                    if ((session?.Version ?? 0) == 0 && end - pos >= 17 &&
                        payload[pos + 8] >= 0xFD && payload[pos + 12] < 0x78)
                    {
                        yield return $"  Token: {tokenName} [ambiguous DONE width without LOGINACK]";
                        yield break;
                    }
                    if (end - pos < width)
                    {
                        yield return $"  Token: {tokenName} [truncated or missing version]";
                        yield break;
                    }
                    ushort status = BitConverter.ToUInt16(payload, pos);
                    ushort curCmd = BitConverter.ToUInt16(payload, pos + 2);
                    ulong raw = width == 8 ? BitConverter.ToUInt32(payload, pos + 4) : BitConverter.ToUInt64(payload, pos + 4);
                    if ((status & 0x10) != 0) validCount = raw;
                    var count = validCount?.ToString() ?? "unavailable";
                    yield return $"  Token: {tokenName} (0x{token:X2}) | Status: 0x{status:X4} ({DescribeDoneStatus(status)}) | CurCmd: 0x{curCmd:X4} | RowCount: {count}";
                    pos += width;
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
                    ushort tokenLen = BitConverter.ToUInt16(payload, pos);
                    pos += 2;
                    if (tokenLen > end - pos) { yield return $"  Token: {tokenName} [truncated]"; yield break; }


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
                    ushort tokenLen = BitConverter.ToUInt16(payload, pos);
                    pos += 2;
                    if (tokenLen > end - pos) { yield return $"  Token: {tokenName} [truncated]"; yield break; }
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
                    ushort tokenLen = BitConverter.ToUInt16(payload, pos);
                    pos += 2;
                    if (tokenLen > end - pos) { yield return $"  Token: {tokenName} [truncated]"; yield break; }

                    if (tokenLen >= 10 && pos + tokenLen <= end)
                    {
                        byte iface = payload[pos];
                        uint tdsVersion = (uint)((payload[pos + 1] << 24) | (payload[pos + 2] << 16) | (payload[pos + 3] << 8) | payload[pos + 4]);
                        if (session != null) { session.Version = tdsVersion; session.HasCek = false; }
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
                    ushort tokenLen = BitConverter.ToUInt16(payload, pos);
                    pos += 2;
                    if (tokenLen > end - pos) { yield return $"  Token: {tokenName} [truncated]"; yield break; }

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
                    bool terminated = false;
                    // Each feature: 1 byte FeatureId + 4 bytes DataLen + DataLen bytes
                    // Terminated by FeatureId = 0xFF
                    while (pos < end)
                    {
                        byte featureId = payload[pos];
                        pos++;
                        if (featureId == 0xFF) { terminated = true; break; }
                        if (pos + 4 > end)
                        {
                            yield return $"    Feature: 0x{featureId:X2} [truncated]";
                            yield break;
                        }
                        uint dataLen = (uint)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                        pos += 4;
                        string featureName = GetFeatureIdName(featureId);
                        if (dataLen > end - pos) { yield return "  [truncated feature data]"; yield break; }
                        if (featureId == 9 && dataLen > 0)
                        {
                            classificationVersion = payload[pos];
                            if (session != null) session.ClassificationVersion = classificationVersion;
                        }
                        if (featureId == 4 && session != null) session.HasCek = true;
                        int dataEnd = pos + (int)dataLen;
                        string featureDetail = TryFormatFeatureExtAckData(featureId, payload, pos, dataEnd);
                        string detailSuffix = string.IsNullOrEmpty(featureDetail) ? "" : $" | {featureDetail}";
                        yield return $"    Feature: {featureName} (0x{featureId:X2}) | DataLength: {dataLen}{detailSuffix}";
                        pos += (int)dataLen;
                    }
                    if (!terminated) { yield return "  [truncated feature list]"; yield break; }
                    break;
                }

                // ── SESSIONSTATE (variable-length with 4-byte length prefix) ─
                case TdsTokenType.SessionState:
                {
                    if (pos + 4 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    uint tokenLen = (uint)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                    pos += 4;
                    yield return $"  Token: {tokenName} (0x{token:X2}) | Length: {tokenLen}";
                    if (tokenLen > end - pos) { yield return "  [truncated token]"; yield break; }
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
                    if (tokenLen > end - pos) { yield return "  [truncated token]"; yield break; }
                    pos += (int)tokenLen;
                    break;
                }

                // ── SSPI (variable-length with 2-byte length prefix) ────────
                case TdsTokenType.Sspi:
                {
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort tokenLen = BitConverter.ToUInt16(payload, pos);
                    pos += 2;
                    if (tokenLen > end - pos) { yield return $"  Token: {tokenName} [truncated]"; yield break; }
                    yield return $"  Token: {tokenName} (0x{token:X2}) — SSPI data | Length: {tokenLen}";
                    pos += tokenLen;
                    break;
                }

                // ── COLMETADATA (special complex structure) ─────────────────
                case TdsTokenType.ColMetadata:
                {
                    alternates = null;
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
                        var (columns, bytesConsumed) = TdsColumnParser.ParseColMetadata(payload, pos, end, session?.HasCek);
                        pos += bytesConsumed;
                        if (columns.Count != colCount) throw new InvalidDataException("Incomplete COLMETADATA");
                        currentColumns = columns;

                        var colDescs = columns.Select(c => $"{c.Name} (0x{c.TypeByte:X2} {c.SqlType})");
                        yield return $"  Token: {tokenName} (0x{token:X2}) — {colCount} column(s): {string.Join(", ", colDescs)}";
                    }
                    break;
                }

                // ── ROW / NBCROW / ALTROW (special — depends on preceding COLMETADATA) ──
                case TdsTokenType.Row:
                case TdsTokenType.NbcRow:
                {
                    if (currentColumns is null || currentColumns.Count == 0)
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) — data row (no column metadata to decode)";
                        // The next byte boundary cannot be inferred without metadata.
                        yield break;
                    }

                    var (values, bytesConsumed2) = token == TdsTokenType.NbcRow
                        ? TdsColumnParser.ReadNbcRow(payload, pos, end, currentColumns)
                        : TdsColumnParser.ReadRow(payload, pos, end, currentColumns);
                    pos += bytesConsumed2;
                    row = values;
                    if (session?.Observe == null) pendingRows.Add(values);
                    break;
                }

                case TdsTokenType.AltMetadata:
                {
                    if (currentColumns == null) { yield return "  [unsupported ALTMETADATA without COLMETADATA]"; yield break; }
                    var (id, columns) = MetadataReader.Alternate(payload, ref pos, end);
                    (alternates ??= new())[id] = columns;
                    yield return $"  Token: ALTMETADATA | Id: {id} | Columns: {columns.Count}";
                    break;
                }
                case TdsTokenType.AltRow:
                {
                    if (pos + 2 > end || alternates == null ||
                        !alternates.TryGetValue(BitConverter.ToUInt16(payload, pos), out alternate))
                    { yield return "  [unsupported ALTROW without metadata]"; yield break; }
                    pos += 2;
                    var (values, consumed) = TdsColumnParser.ReadRow(payload, pos, end, alternate);
                    pos += consumed;
                    row = values;
                    if (session?.Observe == null)
                        foreach (var line in TdsColumnParser.FormatResultSetTable(alternate, [values])) yield return line;
                    break;
                }
                case TdsTokenType.DataClassification:
                    if (classificationVersion is not (1 or 2))
                    { yield return "  [unsupported DATACLASSIFICATION version]"; yield break; }
                    string classification = MetadataReader.Classification(payload, ref pos, end, classificationVersion);
                    yield return $"  Token: DATACLASSIFICATION | {classification}";
                    break;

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
            if (pos > end) { yield return $"  [truncated {tokenName}]"; yield break; }
            session?.Observe?.Invoke(new(token, tokenStart - offset, pos - tokenStart, row, validCount, alternate ?? currentColumns, detailIndex));
        }

        // Flush any remaining rows at end of payload
        if (currentColumns is not null && pendingRows.Count > 0)
        {
            foreach (var line in TdsColumnParser.FormatResultSetTable(currentColumns, pendingRows))
                yield return line;
        }
    }

    // Captures can start after LOGINACK. Accept ALL_HEADERS only if every nested
    // header fits exactly, so a coincidental length cannot swallow RPC parameters.
    private static int SkipHeaders(byte[] bytes, int offset, int length)
    {
        if (length < 4) return offset;
        int total = BitConverter.ToInt32(bytes, offset);
        if (total < 4 || total > length) return offset;
        int cursor = offset + 4;
        int end = offset + total;
        while (cursor < end)
        {
            if (end - cursor < 6) return offset;
            int size = BitConverter.ToInt32(bytes, cursor);
            if (size < 6 || size > end - cursor) return offset;
            cursor += size;
        }
        return cursor;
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

        pos = SkipHeaders(buffer, offset, length);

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
                        if (featureId == 0xFF) break;
                        if (fePos + 4 > end)
                        {
                            yield return $"      Feature: {GetFeatureIdName(featureId)} (0x{featureId:X2}) [truncated]";
                            break;
                        }
                        uint dataLen = BitConverter.ToUInt32(payload, fePos);
                        fePos += 4;
                        string featureName = GetFeatureIdName(featureId);
                        yield return $"      Feature: {featureName} (0x{featureId:X2}) | DataLength: {dataLen}";
                        if (dataLen > end - fePos) { yield return "  [truncated Login7 feature]"; yield break; }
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

        pos = SkipHeaders(buffer, offset, length);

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
            bool incomplete = false;
            while (pos < end && buffer[pos] != 0xFF && buffer[pos] != 0xFE)
            {
                var p = TryReadRpcParam(buffer, ref pos, end);
                if (p is null) { incomplete = true; break; }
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
            if (incomplete)
            {
                yield return $"  [unsupported or truncated RPC parameter near +0x{pos-offset:X}]";
                yield break;
            }
            if (pos < end && buffer[pos++] == 0xFE) yield return "  RPC NOEXEC";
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
        if (pos >= end) return null;
        if (buffer[pos] == 0xF3)
        {
            var reader = new MetadataReader(buffer, pos + 1, end);
            var (type, rows) = reader.Table();
            pos = reader.Position;
            return new RpcParam(name, $"TVP {type}", $"{rows} row(s)", null, null, isOutput, isDefault);
        }

        // RPC and RETURNVALUE have no column name after TYPE_INFO. Classic LOBs
        // have a different wire layout in RPCs. Stop before assuming a row layout.
        if (buffer[pos] is 0x22 or 0x23 or 0x63 ||
            !TdsColumnParser.TryTypeInfo(buffer, ref pos, end, out var info)) return null;

        var (values, length) = TdsColumnParser.ReadRow(buffer, pos, end, [info]);
        pos += length;
        string? value = values[0];
        bool text = info.TypeByte is 0xA7 or 0xAF or 0xE7 or 0xEF or 0xF1 or 0xF4;
        int? handle = info.TypeByte is 0x26 or 0x38 && int.TryParse(value, out int parsed) ? parsed : null;
        string display = value == null ? "NULL" : text ? $"'{Truncate(value, 200).Replace("'", "''")}'" : value;
        return new RpcParam(name, info.SqlType, display, text ? value : null, handle, isOutput, isDefault);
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
