using System.Text;

namespace TDSAnalyzer.Tds;

/// <summary>
/// TDS data type constants (TYPE_INFO type byte values).
/// Reference: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/859eb3d2-80d3-40f6-999d-b5f8152067c6
/// </summary>
public enum TdsDataType : byte
{
    // Fixed-length types (FIXEDLENTYPE)
    Null = 0x1F,           // 0 bytes
    Int1 = 0x30,           // TINYINT — 1 byte
    Bit = 0x32,            // BIT — 1 byte
    Int2 = 0x34,           // SMALLINT — 2 bytes
    Int4 = 0x38,           // INT — 4 bytes
    DateTim4 = 0x3A,       // SMALLDATETIME — 4 bytes
    Flt4 = 0x3B,           // REAL — 4 bytes
    Money = 0x3C,          // MONEY — 8 bytes
    DateTime = 0x3D,       // DATETIME — 8 bytes
    Flt8 = 0x3E,           // FLOAT — 8 bytes
    Money4 = 0x7A,         // SMALLMONEY — 4 bytes
    Int8 = 0x7F,           // BIGINT — 8 bytes

    // Variable-length types (BYTELEN_TYPE — 1-byte length prefix in row data)
    Guid = 0x24,           // UNIQUEIDENTIFIER
    IntN = 0x26,           // Nullable INT (1/2/4/8)
    Decimal = 0x37,        // Legacy DECIMAL (unused)
    Numeric = 0x3F,        // Legacy NUMERIC (unused)
    BitN = 0x68,           // Nullable BIT
    DecimalN = 0x6A,       // DECIMAL
    NumericN = 0x6C,       // NUMERIC
    FltN = 0x6D,           // Nullable FLOAT (4/8)
    MoneyN = 0x6E,         // Nullable MONEY (4/8)
    DateTimeN = 0x6F,      // Nullable DATETIME (4/8)

    // TDS 7.3+ date/time types (BYTELEN_TYPE)
    DateN = 0x28,          // DATE — 3 bytes fixed
    TimeN = 0x29,          // TIME
    DateTime2N = 0x2A,     // DATETIME2
    DateTimeOffsetN = 0x2B,// DATETIMEOFFSET

    // Variable-length types (USHORTLEN_TYPE — 2-byte length prefix in row data)
    BigChar = 0xAF,        // CHAR
    BigVarChar = 0xA7,     // VARCHAR
    NChar = 0xEF,          // NCHAR
    NVarChar = 0xE7,       // NVARCHAR
    BigBinary = 0xAD,      // BINARY
    BigVarBinary = 0xA5,   // VARBINARY

    // LONGLEN_TYPE (4-byte length prefix or PLP)
    Text = 0x23,           // TEXT
    NText = 0x63,          // NTEXT
    Image = 0x22,          // IMAGE
    Variant = 0x62,        // SQL_VARIANT
    Xml = 0xF1,            // XML (PLP)
    Udt = 0xF0,            // CLR UDT (PLP)
    Json = 0xF4,           // JSON (PLP, UTF-8)

    // Special
    SSVariant = 0x62,      // SQL_VARIANT
}

/// <summary>
/// Describes a single column from COLMETADATA.
/// </summary>
public sealed class ColumnInfo
{
    public string Name { get; internal set; } = "";
    public byte TypeByte { get; init; }
    public string TypeName { get; init; } = "";
    public int MaxLength { get; init; }
    public byte Precision { get; init; }
    public ushort Flags { get; internal set; }
    public int CodePage { get; init; }
    public byte Scale { get; init; }
    public string SqlType => TypeByte switch
    {
        0x29 or 0x2A or 0x2B => $"{TypeName}({Scale})",
        0x6A or 0x6C => $"{TypeName}({Precision},{Scale})",
        0xA5 or 0xA7 or 0xAD or 0xAF or 0xE7 or 0xEF when MaxLength == 65535 => $"{TypeName}(max)",
        0xE7 or 0xEF => $"{TypeName}({MaxLength / 2})",
        0xA5 or 0xA7 or 0xAD or 0xAF => $"{TypeName}({MaxLength})",
        _ => TypeName
    };
}

/// <summary>
/// Parses COLMETADATA and ROW tokens from TDS Tabular Result streams.
/// </summary>
public static class TdsColumnParser
{
    /// <summary>
    /// Gets the fixed data length for a FIXEDLENTYPE.
    /// Returns -1 if the type is not a fixed-length type.
    /// </summary>
    public static int GetFixedLength(byte type) => type switch
    {
        (byte)TdsDataType.Null => 0,
        (byte)TdsDataType.Int1 => 1,
        (byte)TdsDataType.Bit => 1,
        (byte)TdsDataType.Int2 => 2,
        (byte)TdsDataType.Int4 => 4,
        (byte)TdsDataType.DateTim4 => 4,
        (byte)TdsDataType.Flt4 => 4,
        (byte)TdsDataType.Money4 => 4,
        (byte)TdsDataType.Money => 8,
        (byte)TdsDataType.DateTime => 8,
        (byte)TdsDataType.Flt8 => 8,
        (byte)TdsDataType.Int8 => 8,
        _ => -1
    };

    /// <summary>
    /// Parses COLMETADATA token body (after the 0x81 token byte).
    /// Returns the list of columns and the number of bytes consumed from <paramref name="payload"/> starting at <paramref name="offset"/>.
    /// </summary>
    public static (List<ColumnInfo> Columns, int BytesConsumed) ParseColMetadata(byte[] payload, int offset, int end, bool? hasCek = null)
    {
        var columns = new List<ColumnInfo>();
        int pos = offset;

        if (pos + 2 > end) return (columns, 0);
        ushort colCount = (ushort)(payload[pos] | (payload[pos + 1] << 8));
        pos += 2;

        if (colCount == 0xFFFF)
            return (columns, pos - offset);

        // Standalone captures can begin after negotiation. Retry only in that case.
        int start = pos;
        if (hasCek == true) pos = SkipCekTable(payload, pos, end);
        if (!TryParseColumns(payload, ref pos, end, colCount, columns))
        {
            if (hasCek.HasValue) throw new InvalidDataException("Invalid column metadata");
            columns.Clear();
            pos = SkipCekTable(payload, start, end);
            if (!TryParseColumns(payload, ref pos, end, colCount, columns))
                throw new InvalidDataException("Incomplete column metadata");
        }
        return (columns, pos - offset);
    }

    /// <summary>
    /// Attempts to skip a CekTable structure.
    /// CekTable: [USHORT tableSize] { entries }
    /// Each entry: [4-byte databaseId] [4-byte cekId] [4-byte cekVersion] [8-byte cekMdVersion]
    ///             [1-byte cekValueCount] { [2-byte encryptedCekLen] [encryptedCek bytes]
    ///             [1-byte keyStoreNameLen] [keyStoreName UTF-16] [2-byte keyPathLen] [keyPath UTF-16]
    ///             [1-byte algNameLen] [algName UTF-16] } * cekValueCount
    /// </summary>
    private static int SkipCekTable(byte[] payload, int pos, int end)
    {
        if (pos + 2 > end) return pos;
        ushort tableSize = (ushort)(payload[pos] | (payload[pos + 1] << 8));
        pos += 2;

        for (int i = 0; i < tableSize; i++)
        {
            // databaseId (4) + cekId (4) + cekVersion (4) + cekMdVersion (8) = 20 bytes
            if (pos + 20 > end) return pos;
            pos += 20;

            // cekValueCount
            if (pos >= end) return pos;
            byte cekValueCount = payload[pos++];

            for (int v = 0; v < cekValueCount; v++)
            {
                // encryptedCekLen (2) + encryptedCek
                if (pos + 2 > end) return pos;
                ushort encCekLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                pos += 2;
                pos += encCekLen;

                // keyStoreNameLen (1) + keyStoreName (UTF-16)
                if (pos >= end) return pos;
                byte ksLen = payload[pos++];
                pos += ksLen * 2;

                // keyPathLen (2) + keyPath (UTF-16)
                if (pos + 2 > end) return pos;
                ushort kpLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                pos += 2;
                pos += kpLen * 2;

                // algNameLen (1) + algName (UTF-16)
                if (pos >= end) return pos;
                byte algLen = payload[pos++];
                pos += algLen * 2;
            }
        }

        return pos;
    }

    /// <summary>
    /// Attempts to parse <paramref name="colCount"/> column definitions starting at <paramref name="pos"/>.
    /// Returns true if all columns were parsed successfully.
    /// </summary>
    internal static bool TryParseColumns(byte[] payload, ref int pos, int end, int colCount, List<ColumnInfo> columns)
    {
        for (int col = 0; col < colCount; col++)
        {
            // UserType (4 bytes) + Flags (2 bytes) = 6 bytes
            if (pos + 6 > end) return false;
            pos += 4; // UserType
            ushort flags = (ushort)(payload[pos] | (payload[pos + 1] << 8));
            pos += 2; // Flags

            if (!TryTypeInfo(payload, ref pos, end, out var info)) return false;
            if (pos >= end) return false;
            int nameBytes = payload[pos++] * 2;
            if (nameBytes > end - pos) return false;
            info.Name = Encoding.Unicode.GetString(payload, pos, nameBytes);
            info.Flags = flags;
            pos += nameBytes;
            columns.Add(info);
        }
        return true;
    }

    internal static bool TryTypeInfo(byte[] payload, ref int pos, int end, out ColumnInfo info)
    {
        info = null!;
        if (pos >= end) return false;
        byte typeByte = payload[pos++];
        string typeName;
        int maxLen = 0;
        int codePage = 0;
        byte precision = 0, scale = 0;

        int fixedLen = GetFixedLength(typeByte);
        if (fixedLen >= 0)
        {
            // Fixed-length type — no extra metadata bytes
            typeName = GetTypeName(typeByte);
            maxLen = fixedLen;
        }
        else
        {
            // Variable-length type — read metadata depending on type
            switch (typeByte)
            {
                // 1-byte maxlen types
                case (byte)TdsDataType.IntN:
                case (byte)TdsDataType.BitN:
                case (byte)TdsDataType.FltN:
                case (byte)TdsDataType.MoneyN:
                case (byte)TdsDataType.DateTimeN:
                case (byte)TdsDataType.Guid:
                    if (pos >= end) return false;
                    maxLen = payload[pos++];
                    typeName = GetNullableTypeName(typeByte, maxLen);
                    break;

                case (byte)TdsDataType.DateN:
                    maxLen = 3;
                    typeName = "date";
                    break;

                case (byte)TdsDataType.TimeN:
                case (byte)TdsDataType.DateTime2N:
                case (byte)TdsDataType.DateTimeOffsetN:
                    if (pos >= end) return false;
                    scale = payload[pos++];
                    typeName = GetTypeName(typeByte);
                    maxLen = typeByte switch
                    {
                        (byte)TdsDataType.TimeN => 3 + (scale > 2 ? 1 : 0) + (scale > 4 ? 1 : 0),
                        (byte)TdsDataType.DateTime2N => 3 + 3 + (scale > 2 ? 1 : 0) + (scale > 4 ? 1 : 0),
                        (byte)TdsDataType.DateTimeOffsetN => 3 + 3 + 2 + (scale > 2 ? 1 : 0) + (scale > 4 ? 1 : 0),
                        _ => 0
                    };
                    break;

                case (byte)TdsDataType.DecimalN:
                case (byte)TdsDataType.NumericN:
                    if (pos + 3 > end) return false;
                    maxLen = payload[pos++]; // max length
                    precision = payload[pos++];
                    scale = payload[pos++];
                    typeName = typeByte == (byte)TdsDataType.DecimalN ? "decimal" : "numeric";
                    break;

                // 2-byte maxlen + collation types (char/varchar/nchar/nvarchar)
                case (byte)TdsDataType.BigChar:
                case (byte)TdsDataType.BigVarChar:
                case (byte)TdsDataType.NChar:
                case (byte)TdsDataType.NVarChar:
                    if (pos + 2 > end) return false;
                    maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    // Collation: 5 bytes
                    if (pos + 5 > end) return false;
                    codePage = WireValue.CodePage(payload, pos);
                    pos += 5;
                    typeName = GetTypeName(typeByte);
                    // For PLP (MAX) types, maxLen == 0xFFFF
                    break;

                // 2-byte maxlen binary types
                case (byte)TdsDataType.BigBinary:
                case (byte)TdsDataType.BigVarBinary:
                    if (pos + 2 > end) return false;
                    maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    typeName = GetTypeName(typeByte);
                    break;

                // Long types with textptr etc (TEXT, NTEXT, IMAGE)
                case (byte)TdsDataType.Text:
                case (byte)TdsDataType.NText:
                case (byte)TdsDataType.Image:
                    if (pos + 4 > end) return false;
                    maxLen = (int)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                    pos += 4;
                    typeName = GetTypeName(typeByte);
                    // Collation for TEXT/NTEXT
                    if (typeByte != (byte)TdsDataType.Image)
                    {
                        if (pos + 5 > end) return false;
                        codePage = WireValue.CodePage(payload, pos);
                        pos += 5;
                    }
                    // Table name (numparts + B_VARCHAR parts)
                    if (pos >= end) return false;
                    byte numParts = payload[pos++];
                    for (int p = 0; p < numParts; p++)
                    {
                        if (pos + 2 > end) return false;
                        ushort partLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2 + partLen * 2;
                    }
                    break;

                // XML (PLP)
                case (byte)TdsDataType.Xml:
                    if (pos >= end) return false;
                    byte xmlSchema = payload[pos++];
                    if (xmlSchema != 0)
                    {
                        // DB and owner are B_VARCHAR, collection is US_VARCHAR.
                        for (int i = 0; i < 2; i++)
                        {
                            if (pos >= end) return false;
                            int chars = payload[pos++];
                            pos += chars * 2;
                        }
                        if (pos + 2 > end) return false;
                        pos += 2 + 2 * BitConverter.ToUInt16(payload, pos);
                    }
                    typeName = "xml";
                    maxLen = -1; // PLP
                    break;

                // JSON (PLP, UTF-8) — TYPE_INFO is just the type byte, no additional metadata
                case (byte)TdsDataType.Json:
                    typeName = "json";
                    maxLen = -1; // PLP
                    break;

                // SQL_VARIANT
                case (byte)TdsDataType.Variant:
                    if (pos + 4 > end) return false;
                    maxLen = (int)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                    pos += 4;
                    typeName = "sql_variant";
                    break;

                // CLR UDT (PLP)
                case (byte)TdsDataType.Udt:
                    if (pos + 2 > end) return false;
                    maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    // DB name
                    if (pos + 1 > end) return false;
                    { byte dbLen = payload[pos++]; pos += dbLen * 2; }
                    // Schema name
                    if (pos + 1 > end) return false;
                    { byte schLen = payload[pos++]; pos += schLen * 2; }
                    // Type name
                    if (pos + 1 > end) return false;
                    { byte tLen = payload[pos++]; pos += tLen * 2; }
                    // Assembly qualified name (2-byte length)
                    if (pos + 2 > end) return false;
                    { ushort aLen = (ushort)(payload[pos] | (payload[pos + 1] << 8)); pos += 2 + aLen * 2; }
                    typeName = "udt";
                    break;

                // VECTOR type (0xF5): 2-byte maxlen (bytes, not dimensions) + 1 byte element type
                case 0xF5:
                    if (pos + 3 > end) return false;
                    maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                    pos += 2;
                    typeName = FormatVectorType(maxLen, payload[pos++]);
                    break;

                default:
                    // Unrecognized type byte — column data is misaligned
                    return false;
            }
        }

        if (pos > end) return false;
        info = new ColumnInfo
        {
            TypeByte = typeByte, TypeName = typeName, MaxLength = maxLen,
            Precision = precision, CodePage = codePage, Scale = scale
        };
        return true;
    }

    /// <summary>
    /// Reads a ROW (0xD1) token's column values given the column metadata.
    /// Returns column values as strings and the bytes consumed.
    /// </summary>
    public static (string?[] Values, int BytesConsumed) ReadRow(byte[] payload, int offset, int end, List<ColumnInfo> columns)
        => ReadValues(payload, offset, end, columns, false);

    public static (string?[] Values, int BytesConsumed) ReadNbcRow(byte[] payload, int offset, int end, List<ColumnInfo> columns)
        => ReadValues(payload, offset, end, columns, true);

    private static (string?[] Values, int BytesConsumed) ReadValues(byte[] payload, int offset, int end,
        List<ColumnInfo> columns, bool compressed)
    {
        string?[] values = new string?[columns.Count];
        int pos = offset + (compressed ? (columns.Count + 7) / 8 : 0);
        if (pos > end) throw new InvalidDataException("Truncated null bitmap");

        for (int i = 0; i < columns.Count; i++)
        {
            if (compressed && (payload[offset + i / 8] & (1 << (i % 8))) != 0) continue;
            if (pos >= end) goto done;
            var col = columns[i];

            int fixedLen = GetFixedLength(col.TypeByte);
            if (fixedLen >= 0)
            {
                // Fixed-length type: read exactly fixedLen bytes
                if (pos + fixedLen > end) goto done;
                values[i] = DecodeFixedValue(payload, pos, col.TypeByte, fixedLen);
                pos += fixedLen;
            }
            else
            {
                switch (col.TypeByte)
                {
                    // BYTELEN types — 1-byte length prefix
                    case (byte)TdsDataType.IntN:
                    case (byte)TdsDataType.BitN:
                    case (byte)TdsDataType.FltN:
                    case (byte)TdsDataType.MoneyN:
                    case (byte)TdsDataType.DateTimeN:
                    case (byte)TdsDataType.Guid:
                    case (byte)TdsDataType.DecimalN:
                    case (byte)TdsDataType.NumericN:
                    case (byte)TdsDataType.DateN:
                    case (byte)TdsDataType.TimeN:
                    case (byte)TdsDataType.DateTime2N:
                    case (byte)TdsDataType.DateTimeOffsetN:
                    {
                        if (pos >= end) goto done;
                        byte len = payload[pos++];
                        if (len == 0)
                        {
                            values[i] = null;
                        }
                        else
                        {
                            if (pos + len > end) goto done;
                            values[i] = DecodeByteLenValue(payload, pos, len, col.TypeByte, col.Scale);
                            pos += len;
                        }
                        break;
                    }

                    // USHORTLEN types (char/varchar/nchar/nvarchar/binary/varbinary)
                    case (byte)TdsDataType.BigChar:
                    case (byte)TdsDataType.BigVarChar:
                    case (byte)TdsDataType.NChar:
                    case (byte)TdsDataType.NVarChar:
                    case (byte)TdsDataType.BigBinary:
                    case (byte)TdsDataType.BigVarBinary:
                    {
                        // For PLP (MAX) types maxLength is 0xFFFF
                        if (col.MaxLength == 0xFFFF || col.MaxLength == -1)
                        {
                            var data = WireValue.Plp(payload, ref pos, end);
                            values[i] = data is null ? null : DecodeStringOrBinary(data, 0, data.Length, col.TypeByte, col.CodePage);
                        }
                        else
                        {
                            if (pos + 2 > end) goto done;
                            ushort len = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                            pos += 2;
                            if (len == 0xFFFF)
                            {
                                values[i] = null;
                            }
                            else
                            {
                                if (pos + len > end) goto done;
                                values[i] = DecodeStringOrBinary(payload, pos, len, col.TypeByte, col.CodePage);
                                pos += len;
                            }
                        }
                        break;
                    }

                    // TEXT / NTEXT / IMAGE — LONGLEN with textptr
                    case (byte)TdsDataType.Text:
                    case (byte)TdsDataType.NText:
                    case (byte)TdsDataType.Image:
                    {
                        if (pos >= end) goto done;
                        byte txtPtrLen = payload[pos++];
                        if (txtPtrLen == 0)
                        {
                            values[i] = null;
                        }
                        else
                        {
                            pos += txtPtrLen; // textptr
                            pos += 8;         // timestamp
                            if (pos + 4 > end) goto done;
                            int dataLen = payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24);
                            pos += 4;
                            if (dataLen < 0 || dataLen > end - pos) goto done;
                            values[i] = DecodeStringOrBinary(payload, pos, dataLen, col.TypeByte, col.CodePage);
                            pos += dataLen;
                        }
                        break;
                    }

                    // XML / JSON / UDT (PLP)
                    case (byte)TdsDataType.Xml:
                    case (byte)TdsDataType.Json:
                    case (byte)TdsDataType.Udt:
                    {
                        var plpData = WireValue.Plp(payload, ref pos, end);
                        if (plpData is null) break;
                        values[i] = col.TypeByte switch
                        {
                            (byte)TdsDataType.Xml => Encoding.Unicode.GetString(plpData),
                            (byte)TdsDataType.Json => Encoding.UTF8.GetString(plpData),
                            _ => $"0x{Convert.ToHexString(plpData)}"
                        };
                        break;
                    }

                    // SQL_VARIANT
                    case (byte)TdsDataType.Variant:
                    {
                        if (pos + 4 > end) goto done;
                        int varLen = payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24);
                        pos += 4;
                        if (varLen == 0)
                        {
                            values[i] = null;
                        }
                        else
                        {
                            if (varLen < 2 || varLen > end - pos) goto done;
                            values[i] = DecodeVariant(payload, pos, varLen);
                            pos += varLen;
                        }
                        break;
                    }

                    // VECTOR type (0xF5): 2-byte length prefix + data
                    // Header: magic(0xA9) + version(0x01) + dimensions(2 LE) + elementType(1) + reserved(3)
                    case 0xF5:
                    {
                        if (pos + 2 > end) goto done;
                        ushort len = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2;
                        if (len == 0xFFFF)
                        {
                            values[i] = null;
                        }
                        else
                        {
                            if (pos + len > end) goto done;
                            values[i] = DecodeVectorValue(payload, pos, len);
                            pos += len;
                        }
                        break;
                    }

                    default:
                        // Unknown type — cannot continue row parsing
                        values[i] = $"<unknown:0x{col.TypeByte:X2}>";
                        goto done;
                }
            }
        }

        return (values, pos - offset);
        done:
        throw new InvalidDataException($"Incomplete or unsupported row at +0x{pos:X}");
    }

    internal static string DecodeVariant(byte[] data, int start, int length)
    {
        byte type = data[start];
        int props = data[start + 1], p = start + 2 + props, n = length - 2 - props;
        if (n < 0) throw new InvalidDataException("Invalid variant metadata");
        if (GetFixedLength(type) == n) return DecodeFixedValue(data, p, type, n);
        return type switch
        {
            0x6A or 0x6C when props == 2 => WireValue.Decimal(data, p, n, data[start + 3]),
            0xA7 or 0xAF or 0xE7 or 0xEF when props == 7 =>
                DecodeStringOrBinary(data, p, n, type, WireValue.CodePage(data, start + 2)),
            0xA5 or 0xAD => "0x" + Convert.ToHexString(data, p, n),
            0x24 or 0x28 when n <= 16 => DecodeByteLenValue(data, p, (byte)n, type, 0),
            0x29 or 0x2A or 0x2B when props == 1 && n <= 10 => DecodeTimeType(data, p, (byte)n, type, data[start + 2]),
            _ => $"<sql_variant type=0x{type:X2} {n}B>"
        };
    }

    internal static string DecodeFixedValue(byte[] buf, int pos, byte type, int len)
    {
        return type switch
        {
            (byte)TdsDataType.Null => "NULL",
            (byte)TdsDataType.Int1 => buf[pos].ToString(),
            (byte)TdsDataType.Bit => (buf[pos] != 0 ? "1" : "0"),
            (byte)TdsDataType.Int2 => ((short)(buf[pos] | (buf[pos + 1] << 8))).ToString(),
            (byte)TdsDataType.Int4 => BitConverter.ToInt32(buf, pos).ToString(),
            (byte)TdsDataType.Int8 => BitConverter.ToInt64(buf, pos).ToString(),
            (byte)TdsDataType.Flt4 => BitConverter.ToSingle(buf, pos).ToString("G", System.Globalization.CultureInfo.InvariantCulture),
            (byte)TdsDataType.Flt8 => BitConverter.ToDouble(buf, pos).ToString("G", System.Globalization.CultureInfo.InvariantCulture),
            (byte)TdsDataType.Money4 => (BitConverter.ToInt32(buf, pos) / 10000.0m).ToString("F4", System.Globalization.CultureInfo.InvariantCulture),
            (byte)TdsDataType.Money =>
                ((((long)BitConverter.ToInt32(buf, pos) << 32) | (uint)BitConverter.ToInt32(buf, pos + 4)) / 10000.0m).ToString("F4", System.Globalization.CultureInfo.InvariantCulture),
            (byte)TdsDataType.DateTim4 =>
                new DateTime(1900, 1, 1).AddDays(BitConverter.ToUInt16(buf, pos))
                    .AddMinutes(BitConverter.ToUInt16(buf, pos + 2)).ToString("yyyy-MM-dd HH:mm"),
            (byte)TdsDataType.DateTime =>
                new DateTime(1900, 1, 1).AddDays(BitConverter.ToInt32(buf, pos))
                    .AddSeconds(BitConverter.ToInt32(buf, pos + 4) / 300.0).ToString("yyyy-MM-dd HH:mm:ss.fff"),
            _ => $"<fixed:{len}B>"
        };
    }

    private static string DecodeByteLenValue(byte[] buf, int pos, byte len, byte type, byte scale)
    {
        return type switch
        {
            (byte)TdsDataType.IntN => len switch
            {
                1 => buf[pos].ToString(),
                2 => BitConverter.ToInt16(buf, pos).ToString(),
                4 => BitConverter.ToInt32(buf, pos).ToString(),
                8 => BitConverter.ToInt64(buf, pos).ToString(),
                _ => $"<intN:{len}B>"
            },
            (byte)TdsDataType.BitN => (buf[pos] != 0 ? "1" : "0"),
            (byte)TdsDataType.FltN => len switch
            {
                4 => BitConverter.ToSingle(buf, pos).ToString("G", System.Globalization.CultureInfo.InvariantCulture),
                8 => BitConverter.ToDouble(buf, pos).ToString("G", System.Globalization.CultureInfo.InvariantCulture),
                _ => $"<fltN:{len}B>"
            },
            (byte)TdsDataType.MoneyN => len switch
            {
                4 => (BitConverter.ToInt32(buf, pos) / 10000.0m).ToString("F4", System.Globalization.CultureInfo.InvariantCulture),
                8 => ((((long)BitConverter.ToInt32(buf, pos) << 32) | (uint)BitConverter.ToInt32(buf, pos + 4)) / 10000.0m).ToString("F4", System.Globalization.CultureInfo.InvariantCulture),
                _ => $"<moneyN:{len}B>"
            },
            (byte)TdsDataType.DateTimeN => len switch
            {
                4 => new DateTime(1900, 1, 1).AddDays(BitConverter.ToUInt16(buf, pos))
                    .AddMinutes(BitConverter.ToUInt16(buf, pos + 2)).ToString("yyyy-MM-dd HH:mm"),
                8 => new DateTime(1900, 1, 1).AddDays(BitConverter.ToInt32(buf, pos))
                    .AddSeconds(BitConverter.ToInt32(buf, pos + 4) / 300.0).ToString("yyyy-MM-dd HH:mm:ss.fff"),
                _ => $"<dtN:{len}B>"
            },
            (byte)TdsDataType.Guid when len == 16 => new Guid(buf.AsSpan(pos, 16)).ToString(),
            (byte)TdsDataType.DateN when len == 3 =>
                new DateTime(1, 1, 1).AddDays(buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16)).ToString("yyyy-MM-dd"),
            (byte)TdsDataType.DecimalN or (byte)TdsDataType.NumericN =>
                WireValue.Decimal(buf, pos, len, scale),
            (byte)TdsDataType.TimeN or (byte)TdsDataType.DateTime2N or (byte)TdsDataType.DateTimeOffsetN =>
                DecodeTimeType(buf, pos, len, type, scale),
            _ => $"<0x{type:X2}:{len}B>"
        };
    }

    internal static string DecodeTimeType(byte[] buf, int pos, byte len, byte type, byte scale)
    {
        int width = scale <= 2 ? 3 : scale <= 4 ? 4 : 5;
        int expected = width + (type switch { 0x29 => 0, 0x2A => 3, _ => 5 });
        if (scale > 7 || len != expected) throw new InvalidDataException("Invalid temporal scale or length");
        long ticks = ReadTimeValue(buf, pos, width) * (long)Math.Pow(10, 7 - scale);
        if (ticks >= TimeSpan.TicksPerDay) throw new InvalidDataException("Time outside day");
        string clock = "HH:mm:ss" + (scale == 0 ? "" : "." + new string('f', scale));
        var culture = System.Globalization.CultureInfo.InvariantCulture;
        if (type == 0x29) return new DateTime(ticks).ToString(clock, culture);
        int p = pos + width;
        int days = buf[p] | buf[p + 1] << 8 | buf[p + 2] << 16;
        var instant = DateTime.MinValue.AddDays(days).AddTicks(ticks);
        string format = "yyyy-MM-dd " + clock;
        if (type == 0x2A) return instant.ToString(format, culture);
        var offset = TimeSpan.FromMinutes(BitConverter.ToInt16(buf, p + 3));
        return new DateTimeOffset(instant, TimeSpan.Zero).ToOffset(offset).ToString(format + " zzz", culture);
    }

    private static long ReadTimeValue(byte[] buf, int pos, int byteCount)
    {
        long val = 0;
        for (int i = 0; i < byteCount; i++)
            val |= (long)buf[pos + i] << (i * 8);
        return val;
    }

    private static string DecodeStringOrBinary(byte[] buf, int pos, int len, byte type, int page)
    {
        return type switch
        {
            (byte)TdsDataType.NChar or (byte)TdsDataType.NVarChar or (byte)TdsDataType.NText =>
                Encoding.Unicode.GetString(buf, pos, len),
            (byte)TdsDataType.BigChar or (byte)TdsDataType.BigVarChar or (byte)TdsDataType.Text =>
                WireValue.Text(buf.AsSpan(pos, len), page),
            _ => len <= 64
                ? $"0x{Convert.ToHexString(buf, pos, len)}"
                : $"0x{Convert.ToHexString(buf, pos, 64)}... ({len}B)"
        };
    }

    /// <summary>
    /// Formats a vector type name from its TYPE_INFO. <paramref name="maxLen"/> is the
    /// per-value byte length (8-byte header + dimensions × element size), not the
    /// dimension count. elementType 0x00 = float32, 0x01 = float16.
    /// </summary>
    public static string FormatVectorType(int maxLen, byte elementType)
    {
        int elementSize = elementType == 0x01 ? 2 : 4;
        int dimensions = Math.Max(0, (maxLen - 8) / elementSize);
        return elementType == 0x01 ? $"vector({dimensions}, float16)" : $"vector({dimensions})";
    }

    /// <summary>
    /// Decodes a vector value from its binary representation.
    /// Header format (8 bytes): magic(0xA9) + version(0x01) + dimensions(2 LE uint16) + elementType(1) + reserved(3)
    /// Followed by dimensions × elementSize bytes of raw element data.
    /// Reference: dotnet/SqlClient SqlVector.cs
    /// </summary>
    public static string DecodeVectorValue(byte[] buf, int pos, int len)
    {
        if (len < 8 || buf[pos] != 0xA9)
            return len <= 64
                ? $"0x{Convert.ToHexString(buf, pos, len)}"
                : $"0x{Convert.ToHexString(buf, pos, 64)}... ({len}B)";

        ushort dimensions = (ushort)(buf[pos + 2] | (buf[pos + 3] << 8));
        byte elementType = buf[pos + 4];
        int dataBytes = len - 8;

        // elementType 0x00 = float32, 0x01 = float16
        if (elementType == 0x00 && dataBytes == dimensions * sizeof(float))
        {
            var values = new float[dimensions];
            for (int i = 0; i < dimensions; i++)
                values[i] = BitConverter.ToSingle(buf, pos + 8 + i * 4);
            return $"[{string.Join(", ", values.Select(v => v.ToString("G", System.Globalization.CultureInfo.InvariantCulture)))}]";
        }

        if (elementType == 0x01 && dataBytes == dimensions * sizeof(short))
        {
            var values = new Half[dimensions];
            for (int i = 0; i < dimensions; i++)
                values[i] = BitConverter.ToHalf(buf, pos + 8 + i * 2);
            return $"[{string.Join(", ", values.Select(v => v.ToString("G", System.Globalization.CultureInfo.InvariantCulture)))}]";
        }

        return dataBytes <= 64
            ? $"0x{Convert.ToHexString(buf, pos + 8, dataBytes)}"
            : $"0x{Convert.ToHexString(buf, pos + 8, 64)}... ({dataBytes}B)";
    }

    private static string GetTypeName(byte type) => type switch
    {
        (byte)TdsDataType.Null => "null",
        (byte)TdsDataType.Int1 => "tinyint",
        (byte)TdsDataType.Bit => "bit",
        (byte)TdsDataType.Int2 => "smallint",
        (byte)TdsDataType.Int4 => "int",
        (byte)TdsDataType.Int8 => "bigint",
        (byte)TdsDataType.Flt4 => "real",
        (byte)TdsDataType.Flt8 => "float",
        (byte)TdsDataType.Money4 => "smallmoney",
        (byte)TdsDataType.Money => "money",
        (byte)TdsDataType.DateTim4 => "smalldatetime",
        (byte)TdsDataType.DateTime => "datetime",
        (byte)TdsDataType.BigChar => "char",
        (byte)TdsDataType.BigVarChar => "varchar",
        (byte)TdsDataType.NChar => "nchar",
        (byte)TdsDataType.NVarChar => "nvarchar",
        (byte)TdsDataType.BigBinary => "binary",
        (byte)TdsDataType.BigVarBinary => "varbinary",
        (byte)TdsDataType.Text => "text",
        (byte)TdsDataType.NText => "ntext",
        (byte)TdsDataType.Image => "image",
        (byte)TdsDataType.Xml => "xml",
        (byte)TdsDataType.Udt => "udt",
        (byte)TdsDataType.Variant => "sql_variant",
        (byte)TdsDataType.DateN => "date",
        (byte)TdsDataType.TimeN => "time",
        (byte)TdsDataType.DateTime2N => "datetime2",
        (byte)TdsDataType.DateTimeOffsetN => "datetimeoffset",
        _ => $"0x{type:X2}"
    };

    private static string GetNullableTypeName(byte type, int maxLen) => type switch
    {
        (byte)TdsDataType.IntN => maxLen switch { 1 => "tinyint", 2 => "smallint", 4 => "int", 8 => "bigint", _ => $"intN({maxLen})" },
        (byte)TdsDataType.BitN => "bit",
        (byte)TdsDataType.FltN => maxLen switch { 4 => "real", 8 => "float", _ => $"fltN({maxLen})" },
        (byte)TdsDataType.MoneyN => maxLen switch { 4 => "smallmoney", 8 => "money", _ => $"moneyN({maxLen})" },
        (byte)TdsDataType.DateTimeN => maxLen switch { 4 => "smalldatetime", 8 => "datetime", _ => $"dtN({maxLen})" },
        (byte)TdsDataType.Guid => "uniqueidentifier",
        _ => $"0x{type:X2}({maxLen})"
    };

    /// <summary>
    /// Formats column values and headers into an aligned table string for console output.
    /// </summary>
    public static IEnumerable<string> FormatResultSetTable(List<ColumnInfo> columns, List<string?[]> rows)
    {
        rows = rows.Select(r => r.Select<string?, string?>(v => v switch
        {
            null => "NULL", "NULL" => "\"NULL\"", "" => "\"\"",
            _ => v.Length > 120 ? v[..90] + $"…({v.Length} chars)…" + v[^10..] : v
        }).ToArray()).ToList();
        if (columns.Count == 0) yield break;

        // Compute column widths — no truncation
        int[] widths = new int[columns.Count];
        for (int i = 0; i < columns.Count; i++)
        {
            widths[i] = Math.Max(columns[i].Name.Length, columns[i].SqlType.Length);
            foreach (var row in rows)
            {
                if (i < row.Length && row[i] is not null)
                    widths[i] = Math.Max(widths[i], row[i]!.Length);
            }
            widths[i] = Math.Max(widths[i], 4);
        }

        // Header row
        var sb = new StringBuilder("  | ");
        for (int i = 0; i < columns.Count; i++)
        {
            sb.Append(Pad(columns[i].Name, widths[i]));
            if (i < columns.Count - 1) sb.Append(" | ");
        }
        sb.Append(" |");
        yield return sb.ToString();

        // Type row
        sb.Clear().Append("  | ");
        for (int i = 0; i < columns.Count; i++)
        {
            sb.Append(Pad(columns[i].SqlType, widths[i]));
            if (i < columns.Count - 1) sb.Append(" | ");
        }
        sb.Append(" |");
        yield return sb.ToString();

        // Separator
        sb.Clear().Append("  |-");
        for (int i = 0; i < columns.Count; i++)
        {
            sb.Append(new string('-', widths[i]));
            if (i < columns.Count - 1) sb.Append("-+-");
        }
        sb.Append("-|");
        yield return sb.ToString();

        // Data rows
        foreach (var row in rows)
        {
            sb.Clear().Append("  | ");
            for (int i = 0; i < columns.Count; i++)
            {
                string val = i < row.Length ? (row[i] ?? "NULL") : "";
                sb.Append(Pad(val, widths[i]));
                if (i < columns.Count - 1) sb.Append(" | ");
            }
            sb.Append(" |");
            yield return sb.ToString();
        }
    }

    private static string Pad(string s, int width) =>
        s.Length > width ? s[..width] : s.PadRight(width);
}
