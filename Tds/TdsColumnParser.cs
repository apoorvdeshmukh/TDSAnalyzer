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
    public string Name { get; init; } = "";
    public byte TypeByte { get; init; }
    public string TypeName { get; init; } = "";
    public int MaxLength { get; init; }
    public byte Precision { get; init; }
    public byte Scale { get; init; }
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
    public static (List<ColumnInfo> Columns, int BytesConsumed) ParseColMetadata(byte[] payload, int offset, int end)
    {
        var columns = new List<ColumnInfo>();
        int pos = offset;

        if (pos + 2 > end) return (columns, 0);
        ushort colCount = (ushort)(payload[pos] | (payload[pos + 1] << 8));
        pos += 2;

        if (colCount == 0xFFFF)
            return (columns, pos - offset);

        // CekTable: present when Always Encrypted is negotiated.
        // The CekTable appears as a USHORT entry count right after colCount.
        // We detect it by attempting a "dry run" parse — if the first column parse
        // fails with the current position, we try skipping a CekTable.
        int savedPos = pos;
        bool parsedOk = TryParseColumns(payload, ref pos, end, colCount, columns);
        if (!parsedOk)
        {
            // Parsing failed — try skipping a CekTable from the saved position
            columns.Clear();
            pos = savedPos;
            pos = SkipCekTable(payload, pos, end);
            TryParseColumns(payload, ref pos, end, colCount, columns);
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
    private static bool TryParseColumns(byte[] payload, ref int pos, int end, int colCount, List<ColumnInfo> columns)
    {
        for (int col = 0; col < colCount; col++)
        {
            // UserType (4 bytes) + Flags (2 bytes) = 6 bytes
            if (pos + 6 > end) return false;
            pos += 4; // UserType
            ushort flags = (ushort)(payload[pos] | (payload[pos + 1] << 8));
            pos += 2; // Flags

            if (pos >= end) return false;
            byte typeByte = payload[pos++];
            string typeName;
            int maxLen = 0;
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
                        if (pos >= end) goto done;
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
                        if (pos >= end) goto done;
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
                        if (pos + 3 > end) goto done;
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
                        if (pos + 2 > end) goto done;
                        maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2;
                        // Collation: 5 bytes
                        if (pos + 5 > end) goto done;
                        pos += 5;
                        typeName = GetTypeName(typeByte);
                        // For PLP (MAX) types, maxLen == 0xFFFF
                        break;

                    // 2-byte maxlen binary types
                    case (byte)TdsDataType.BigBinary:
                    case (byte)TdsDataType.BigVarBinary:
                        if (pos + 2 > end) goto done;
                        maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2;
                        typeName = GetTypeName(typeByte);
                        break;

                    // Long types with textptr etc (TEXT, NTEXT, IMAGE)
                    case (byte)TdsDataType.Text:
                    case (byte)TdsDataType.NText:
                    case (byte)TdsDataType.Image:
                        if (pos + 4 > end) goto done;
                        maxLen = (int)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                        pos += 4;
                        typeName = GetTypeName(typeByte);
                        // Collation for TEXT/NTEXT
                        if (typeByte != (byte)TdsDataType.Image)
                        {
                            if (pos + 5 > end) goto done;
                            pos += 5;
                        }
                        // Table name (numparts + B_VARCHAR parts)
                        if (pos >= end) goto done;
                        byte numParts = payload[pos++];
                        for (int p = 0; p < numParts; p++)
                        {
                            if (pos + 2 > end) goto done;
                            ushort partLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                            pos += 2 + partLen * 2;
                        }
                        break;

                    // XML (PLP)
                    case (byte)TdsDataType.Xml:
                        if (pos >= end) goto done;
                        byte xmlSchema = payload[pos++];
                        if (xmlSchema != 0)
                        {
                            // Skip schema info: dbname, owning schema, xml schema collection
                            for (int s = 0; s < 3; s++)
                            {
                                if (pos + 2 > end) goto done;
                                ushort sLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                                pos += 2 + sLen * 2;
                            }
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
                        if (pos + 4 > end) goto done;
                        maxLen = (int)(payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24));
                        pos += 4;
                        typeName = "sql_variant";
                        break;

                    // CLR UDT (PLP)
                    case (byte)TdsDataType.Udt:
                        if (pos + 2 > end) goto done;
                        maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2;
                        // DB name
                        if (pos + 1 > end) goto done;
                        { byte dbLen = payload[pos++]; pos += dbLen * 2; }
                        // Schema name
                        if (pos + 1 > end) goto done;
                        { byte schLen = payload[pos++]; pos += schLen * 2; }
                        // Type name
                        if (pos + 1 > end) goto done;
                        { byte tLen = payload[pos++]; pos += tLen * 2; }
                        // Assembly qualified name (2-byte length)
                        if (pos + 2 > end) goto done;
                        { ushort aLen = (ushort)(payload[pos] | (payload[pos + 1] << 8)); pos += 2 + aLen * 2; }
                        typeName = "udt";
                        break;

                    // VECTOR type (0xF5): 2-byte maxlen (bytes, not dimensions) + 1 byte element type
                    case 0xF5:
                        if (pos + 3 > end) goto done;
                        maxLen = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2;
                        typeName = FormatVectorType(maxLen, payload[pos++]);
                        break;

                    default:
                        // Unrecognized type byte — column data is misaligned
                        goto done;
                }
            }

            // Column name: B_VARCHAR (1-byte char count + UTF-16LE)
            string colName = "";
            if (pos < end)
            {
                byte nameLen = payload[pos++];
                if (pos + nameLen * 2 <= end)
                {
                    colName = Encoding.Unicode.GetString(payload, pos, nameLen * 2);
                    pos += nameLen * 2;
                }
            }

            columns.Add(new ColumnInfo
            {
                Name = colName,
                TypeByte = typeByte,
                TypeName = typeName,
                MaxLength = maxLen,
                Precision = precision,
                Scale = scale
            });
        }

        return true;

        done:
        return false;
    }

    /// <summary>
    /// Reads a ROW (0xD1) token's column values given the column metadata.
    /// Returns column values as strings and the bytes consumed.
    /// </summary>
    public static (string?[] Values, int BytesConsumed) ReadRow(byte[] payload, int offset, int end, List<ColumnInfo> columns)
    {
        string?[] values = new string?[columns.Count];
        int pos = offset;

        for (int i = 0; i < columns.Count; i++)
        {
            if (pos >= end) break;
            var col = columns[i];

            int fixedLen = GetFixedLength(col.TypeByte);
            if (fixedLen >= 0)
            {
                // Fixed-length type: read exactly fixedLen bytes
                if (pos + fixedLen > end) break;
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
                            values[i] = "NULL";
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
                            // PLP format: 8 byte total length, then chunks (4-byte len + data), terminated by 0-length chunk
                            if (pos + 8 > end) goto done;
                            ulong plpLen = BitConverter.ToUInt64(payload, pos);
                            pos += 8;
                            if (plpLen == 0xFFFFFFFFFFFFFFFF)
                            {
                                values[i] = "NULL";
                                break;
                            }
                            var plpData = new List<byte>();
                            while (pos + 4 <= end)
                            {
                                uint chunkLen = BitConverter.ToUInt32(payload, pos);
                                pos += 4;
                                if (chunkLen == 0) break;
                                if (pos + (int)chunkLen > end) goto done;
                                for (int c = 0; c < (int)chunkLen; c++)
                                    plpData.Add(payload[pos + c]);
                                pos += (int)chunkLen;
                            }
                            values[i] = DecodeStringOrBinary(plpData.ToArray(), 0, plpData.Count, col.TypeByte);
                        }
                        else
                        {
                            if (pos + 2 > end) goto done;
                            ushort len = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                            pos += 2;
                            if (len == 0xFFFF)
                            {
                                values[i] = "NULL";
                            }
                            else
                            {
                                if (pos + len > end) goto done;
                                values[i] = DecodeStringOrBinary(payload, pos, len, col.TypeByte);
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
                            values[i] = "NULL";
                        }
                        else
                        {
                            pos += txtPtrLen; // textptr
                            pos += 8;         // timestamp
                            if (pos + 4 > end) goto done;
                            int dataLen = payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24);
                            pos += 4;
                            if (pos + dataLen > end) goto done;
                            values[i] = DecodeStringOrBinary(payload, pos, dataLen, col.TypeByte);
                            pos += dataLen;
                        }
                        break;
                    }

                    // XML / JSON / UDT (PLP)
                    case (byte)TdsDataType.Xml:
                    case (byte)TdsDataType.Json:
                    case (byte)TdsDataType.Udt:
                    {
                        if (pos + 8 > end) goto done;
                        ulong plpLen = BitConverter.ToUInt64(payload, pos);
                        pos += 8;
                        if (plpLen == 0xFFFFFFFFFFFFFFFF)
                        {
                            values[i] = "NULL";
                            break;
                        }
                        var plpData = new List<byte>();
                        while (pos + 4 <= end)
                        {
                            uint chunkLen = BitConverter.ToUInt32(payload, pos);
                            pos += 4;
                            if (chunkLen == 0) break;
                            if (pos + (int)chunkLen > end) goto done;
                            for (int c = 0; c < (int)chunkLen; c++)
                                plpData.Add(payload[pos + c]);
                            pos += (int)chunkLen;
                        }
                        values[i] = col.TypeByte switch
                        {
                            (byte)TdsDataType.Xml => Encoding.Unicode.GetString(plpData.ToArray()),
                            (byte)TdsDataType.Json => Encoding.UTF8.GetString(plpData.ToArray()),
                            _ => $"0x{Convert.ToHexString(plpData.ToArray())}"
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
                            values[i] = "NULL";
                        }
                        else
                        {
                            if (pos + varLen > end) goto done;
                            values[i] = $"<sql_variant:{varLen}B>";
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
                            values[i] = "NULL";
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

        done:
        return (values, pos - offset);
    }

    /// <summary>
    /// Reads an NBCROW (0xD2) token's column values (null-bit-compressed).
    /// </summary>
    public static (string?[] Values, int BytesConsumed) ReadNbcRow(byte[] payload, int offset, int end, List<ColumnInfo> columns)
    {
        string?[] values = new string?[columns.Count];
        int pos = offset;

        // Null bitmap: ceil(colCount / 8) bytes
        int bitmapBytes = (columns.Count + 7) / 8;
        if (pos + bitmapBytes > end)
            return (values, 0);

        byte[] nullBitmap = new byte[bitmapBytes];
        Array.Copy(payload, pos, nullBitmap, 0, bitmapBytes);
        pos += bitmapBytes;

        for (int i = 0; i < columns.Count; i++)
        {
            bool isNull = (nullBitmap[i / 8] & (1 << (i % 8))) != 0;
            if (isNull)
            {
                values[i] = "NULL";
                continue;
            }

            if (pos >= end) break;
            var col = columns[i];

            int fixedLen = GetFixedLength(col.TypeByte);
            if (fixedLen >= 0)
            {
                if (pos + fixedLen > end) break;
                values[i] = DecodeFixedValue(payload, pos, col.TypeByte, fixedLen);
                pos += fixedLen;
            }
            else
            {
                // For NBC rows, nullable types still have their length prefix for non-null values
                // but the null bitmap already tells us it's not null.
                // Re-use the same logic as ReadRow for the value portion.
                switch (col.TypeByte)
                {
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
                        if (len == 0) { values[i] = "NULL"; break; }
                        if (pos + len > end) goto done;
                        values[i] = DecodeByteLenValue(payload, pos, len, col.TypeByte, col.Scale);
                        pos += len;
                        break;
                    }

                    case (byte)TdsDataType.BigChar:
                    case (byte)TdsDataType.BigVarChar:
                    case (byte)TdsDataType.NChar:
                    case (byte)TdsDataType.NVarChar:
                    case (byte)TdsDataType.BigBinary:
                    case (byte)TdsDataType.BigVarBinary:
                    {
                        if (col.MaxLength == 0xFFFF || col.MaxLength == -1)
                        {
                            if (pos + 8 > end) goto done;
                            ulong plpLen = BitConverter.ToUInt64(payload, pos);
                            pos += 8;
                            if (plpLen == 0xFFFFFFFFFFFFFFFF) { values[i] = "NULL"; break; }
                            var plpData = new List<byte>();
                            while (pos + 4 <= end)
                            {
                                uint chunkLen = BitConverter.ToUInt32(payload, pos);
                                pos += 4;
                                if (chunkLen == 0) break;
                                if (pos + (int)chunkLen > end) goto done;
                                for (int c = 0; c < (int)chunkLen; c++)
                                    plpData.Add(payload[pos + c]);
                                pos += (int)chunkLen;
                            }
                            values[i] = DecodeStringOrBinary(plpData.ToArray(), 0, plpData.Count, col.TypeByte);
                        }
                        else
                        {
                            if (pos + 2 > end) goto done;
                            ushort len = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                            pos += 2;
                            if (len == 0xFFFF) { values[i] = "NULL"; break; }
                            if (pos + len > end) goto done;
                            values[i] = DecodeStringOrBinary(payload, pos, len, col.TypeByte);
                            pos += len;
                        }
                        break;
                    }

                    case (byte)TdsDataType.Text:
                    case (byte)TdsDataType.NText:
                    case (byte)TdsDataType.Image:
                    {
                        if (pos >= end) goto done;
                        byte txtPtrLen = payload[pos++];
                        if (txtPtrLen == 0) { values[i] = "NULL"; break; }
                        pos += txtPtrLen + 8;
                        if (pos + 4 > end) goto done;
                        int dataLen = payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24);
                        pos += 4;
                        if (pos + dataLen > end) goto done;
                        values[i] = DecodeStringOrBinary(payload, pos, dataLen, col.TypeByte);
                        pos += dataLen;
                        break;
                    }

                    case (byte)TdsDataType.Xml:
                    case (byte)TdsDataType.Json:
                    case (byte)TdsDataType.Udt:
                    {
                        if (pos + 8 > end) goto done;
                        ulong plpLen = BitConverter.ToUInt64(payload, pos);
                        pos += 8;
                        if (plpLen == 0xFFFFFFFFFFFFFFFF) { values[i] = "NULL"; break; }
                        var plpData = new List<byte>();
                        while (pos + 4 <= end)
                        {
                            uint chunkLen = BitConverter.ToUInt32(payload, pos);
                            pos += 4;
                            if (chunkLen == 0) break;
                            if (pos + (int)chunkLen > end) goto done;
                            for (int c = 0; c < (int)chunkLen; c++)
                                plpData.Add(payload[pos + c]);
                            pos += (int)chunkLen;
                        }
                        values[i] = col.TypeByte switch
                        {
                            (byte)TdsDataType.Xml => Encoding.Unicode.GetString(plpData.ToArray()),
                            (byte)TdsDataType.Json => Encoding.UTF8.GetString(plpData.ToArray()),
                            _ => $"0x{Convert.ToHexString(plpData.ToArray())}"
                        };
                        break;
                    }

                    case (byte)TdsDataType.Variant:
                    {
                        if (pos + 4 > end) goto done;
                        int varLen = payload[pos] | (payload[pos + 1] << 8) | (payload[pos + 2] << 16) | (payload[pos + 3] << 24);
                        pos += 4;
                        if (varLen == 0) { values[i] = "NULL"; break; }
                        if (pos + varLen > end) goto done;
                        values[i] = $"<sql_variant:{varLen}B>";
                        pos += varLen;
                        break;
                    }

                    // VECTOR type (0xF5)
                    case 0xF5:
                    {
                        if (pos + 2 > end) goto done;
                        ushort len = (ushort)(payload[pos] | (payload[pos + 1] << 8));
                        pos += 2;
                        if (len == 0xFFFF) { values[i] = "NULL"; break; }
                        if (pos + len > end) goto done;
                        values[i] = DecodeVectorValue(payload, pos, len);
                        pos += len;
                        break;
                    }

                    default:
                        values[i] = $"<unknown:0x{col.TypeByte:X2}>";
                        goto done;
                }
            }
        }

        done:
        return (values, pos - offset);
    }

    private static string DecodeFixedValue(byte[] buf, int pos, byte type, int len)
    {
        return type switch
        {
            (byte)TdsDataType.Null => "NULL",
            (byte)TdsDataType.Int1 => buf[pos].ToString(),
            (byte)TdsDataType.Bit => (buf[pos] != 0 ? "1" : "0"),
            (byte)TdsDataType.Int2 => ((short)(buf[pos] | (buf[pos + 1] << 8))).ToString(),
            (byte)TdsDataType.Int4 => BitConverter.ToInt32(buf, pos).ToString(),
            (byte)TdsDataType.Int8 => BitConverter.ToInt64(buf, pos).ToString(),
            (byte)TdsDataType.Flt4 => BitConverter.ToSingle(buf, pos).ToString("G"),
            (byte)TdsDataType.Flt8 => BitConverter.ToDouble(buf, pos).ToString("G"),
            (byte)TdsDataType.Money4 => (BitConverter.ToInt32(buf, pos) / 10000.0m).ToString("F4"),
            (byte)TdsDataType.Money =>
                ((((long)BitConverter.ToInt32(buf, pos) << 32) | (uint)BitConverter.ToInt32(buf, pos + 4)) / 10000.0m).ToString("F4"),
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
                4 => BitConverter.ToSingle(buf, pos).ToString("G"),
                8 => BitConverter.ToDouble(buf, pos).ToString("G"),
                _ => $"<fltN:{len}B>"
            },
            (byte)TdsDataType.MoneyN => len switch
            {
                4 => (BitConverter.ToInt32(buf, pos) / 10000.0m).ToString("F4"),
                8 => ((((long)BitConverter.ToInt32(buf, pos) << 32) | (uint)BitConverter.ToInt32(buf, pos + 4)) / 10000.0m).ToString("F4"),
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
                DecodeDecimal(buf, pos, len, scale),
            (byte)TdsDataType.TimeN or (byte)TdsDataType.DateTime2N or (byte)TdsDataType.DateTimeOffsetN =>
                DecodeTimeType(buf, pos, len, type, scale),
            _ => $"<0x{type:X2}:{len}B>"
        };
    }

    private static string DecodeDecimal(byte[] buf, int pos, byte len, byte scale)
    {
        if (len < 1) return "<decimal:0B>";
        byte sign = buf[pos];
        // Remaining bytes are the integer value in little-endian
        int intBytes = len - 1;
        if (intBytes <= 0) return sign == 0 ? "-0" : "0";

        // Build a 128-bit integer from little-endian bytes
        decimal result = 0;
        decimal multiplier = 1;
        for (int i = 0; i < intBytes && i < 16; i++)
        {
            result += buf[pos + 1 + i] * multiplier;
            multiplier *= 256;
        }

        // Apply scale
        for (int i = 0; i < scale; i++)
            result /= 10m;

        if (sign == 0) result = -result;
        return result.ToString();
    }

    private static string DecodeTimeType(byte[] buf, int pos, byte len, byte type, byte scale)
    {
        try
        {
            int timeBytes = scale <= 2 ? 3 : scale <= 4 ? 4 : 5;

            if (type == (byte)TdsDataType.TimeN)
            {
                long ticks = ReadTimeValue(buf, pos, timeBytes);
                var ts = TimeSpan.FromTicks(ticks * (long)Math.Pow(10, 7 - scale));
                return ts.ToString(@"hh\:mm\:ss") + (scale > 0 ? "." + ts.ToString("fffffff")[..scale] : "");
            }

            if (type == (byte)TdsDataType.DateTime2N)
            {
                long ticks = ReadTimeValue(buf, pos, timeBytes);
                int datePos = pos + timeBytes;
                if (datePos + 3 > pos + len) return $"<datetime2:{len}B>";
                int days = buf[datePos] | (buf[datePos + 1] << 8) | (buf[datePos + 2] << 16);
                var dt = new DateTime(1, 1, 1).AddDays(days).Add(TimeSpan.FromTicks(ticks * (long)Math.Pow(10, 7 - scale)));
                return dt.ToString("yyyy-MM-dd HH:mm:ss") + (scale > 0 ? "." + dt.ToString("fffffff")[..scale] : "");
            }

            if (type == (byte)TdsDataType.DateTimeOffsetN)
            {
                long ticks = ReadTimeValue(buf, pos, timeBytes);
                int datePos = pos + timeBytes;
                if (datePos + 5 > pos + len) return $"<dto:{len}B>";
                int days = buf[datePos] | (buf[datePos + 1] << 8) | (buf[datePos + 2] << 16);
                short offsetMin = BitConverter.ToInt16(buf, datePos + 3);
                var dt = new DateTime(1, 1, 1).AddDays(days).Add(TimeSpan.FromTicks(ticks * (long)Math.Pow(10, 7 - scale)));
                var dto = new DateTimeOffset(dt, TimeSpan.FromMinutes(offsetMin));
                return dto.ToString("yyyy-MM-dd HH:mm:ss") + (scale > 0 ? "." + dto.ToString("fffffff")[..scale] : "") +
                       dto.ToString(" zzz");
            }
        }
        catch
        {
            // Fall through
        }

        return $"<time-type:0x{type:X2}:{len}B>";
    }

    private static long ReadTimeValue(byte[] buf, int pos, int byteCount)
    {
        long val = 0;
        for (int i = 0; i < byteCount; i++)
            val |= (long)buf[pos + i] << (i * 8);
        return val;
    }

    private static string DecodeStringOrBinary(byte[] buf, int pos, int len, byte type)
    {
        return type switch
        {
            (byte)TdsDataType.NChar or (byte)TdsDataType.NVarChar or (byte)TdsDataType.NText =>
                Encoding.Unicode.GetString(buf, pos, len),
            (byte)TdsDataType.BigChar or (byte)TdsDataType.BigVarChar or (byte)TdsDataType.Text =>
                Encoding.UTF8.GetString(buf, pos, len),  // Approximation; actual codepage depends on collation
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
            return $"[{string.Join(", ", values.Select(v => v.ToString("G")))}]";
        }

        if (elementType == 0x01 && dataBytes == dimensions * sizeof(short))
        {
            var values = new Half[dimensions];
            for (int i = 0; i < dimensions; i++)
                values[i] = BitConverter.ToHalf(buf, pos + 8 + i * 2);
            return $"[{string.Join(", ", values.Select(v => v.ToString("G")))}]";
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
        if (columns.Count == 0) yield break;

        // Compute column widths — no truncation
        int[] widths = new int[columns.Count];
        for (int i = 0; i < columns.Count; i++)
        {
            widths[i] = Math.Max(columns[i].Name.Length, columns[i].TypeName.Length);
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
            sb.Append(Pad(columns[i].TypeName, widths[i]));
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
