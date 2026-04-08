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
    /// </summary>
    public static IEnumerable<string> ParseTabularResult(byte[] payload, int offset, int length)
    {
        int end = offset + length;
        int pos = offset;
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
                        yield return $"    Feature: 0x{featureId:X2} | DataLength: {dataLen}";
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
                    if (pos + 2 > end) { yield return $"  Token: {tokenName} (0x{token:X2}) [truncated]"; yield break; }
                    ushort colCount = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    if (colCount == 0xFFFF)
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) — no metadata (0xFFFF)";
                        pos += 2;
                    }
                    else
                    {
                        yield return $"  Token: {tokenName} (0x{token:X2}) — {colCount} column(s)";
                        // Cannot parse the variable-length column definitions without full type info
                        yield break;
                    }
                    break;
                }

                // ── ROW / NBCROW / ALTROW (special — depends on preceding COLMETADATA) ──
                case TdsTokenType.Row:
                case TdsTokenType.NbcRow:
                case TdsTokenType.AltRow:
                {
                    yield return $"  Token: {tokenName} (0x{token:X2}) — data row";
                    // Cannot parse without column metadata context
                    yield break;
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
    /// Parses a PreLogin packet payload and returns descriptions of each option.
    /// </summary>
    public static IEnumerable<string> ParsePreLogin(byte[] payload, int offset, int length)
    {
        int end = offset + length;
        int pos = offset;

        // PreLogin consists of option tokens followed by a terminator (0xFF),
        // then the option data. Each option entry: 1 byte type, 2 bytes offset, 2 bytes length.
        var options = new List<(byte Type, ushort DataOffset, ushort DataLength)>();
        while (pos < end)
        {
            byte optionType = payload[pos];
            if (optionType == 0xFF)
            {
                pos++;
                break;
            }
            if (pos + 5 > end)
            {
                yield return $"  PreLogin option 0x{optionType:X2} [truncated]";
                yield break;
            }
            ushort dataOffset = (ushort)((payload[pos + 1] << 8) | payload[pos + 2]);
            ushort dataLength = (ushort)((payload[pos + 3] << 8) | payload[pos + 4]);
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
                    0x03 when dataLen >= 1 => // MARS
                        $" — {(payload[absOff] == 0 ? "Off" : "On")}",
                    _ => $" — {dataLen} byte(s)"
                };
            }

            yield return $"  PreLogin: {optName} (0x{optType:X2}) | Offset: {dataOff} | Length: {dataLen}{detail}";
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
