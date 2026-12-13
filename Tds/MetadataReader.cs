using System.Buffers.Binary;
using System.Text;

namespace TDSAnalyzer.Tds;

/// <summary>Bounded cursor for nested metadata with no outer length field.</summary>
internal ref struct MetadataReader(byte[] data, int start, int end)
{
    public int Position { get; private set; } = start;

    private ReadOnlySpan<byte> Take(int size)
    {
        if (size > end - Position) throw new InvalidDataException("Truncated nested metadata");
        Position += size;
        return data.AsSpan(Position - size, size);
    }

    private byte Byte() => Take(1)[0];
    private ushort U16() => BinaryPrimitives.ReadUInt16LittleEndian(Take(2));
    private string Name() => Encoding.Unicode.GetString(Take(2 * Byte()));

    public static string Classification(byte[] bytes, ref int pos, int limit, int version)
    {
        var reader = new MetadataReader(bytes, pos, limit);
        int labels = reader.DictionaryCount();
        int types = reader.DictionaryCount();
        if (version >= 2) reader.Take(4);
        int columns = reader.U16();
        for (int i = 0; i < columns; i++)
        {
            int properties = reader.U16();
            reader.Take(properties * (version >= 2 ? 8 : 4));
        }
        pos = reader.Position;
        return $"{labels} labels, {types} information types, {columns} columns";
    }

    private int DictionaryCount()
    {
        int count = U16();
        for (int i = 0; i < count * 2; i++) Take(2 * Byte());
        return count;
    }

    public static (ushort Id, List<ColumnInfo> Columns) Alternate(byte[] bytes, ref int pos, int limit)
    {
        var reader = new MetadataReader(bytes, pos, limit);
        int count = reader.U16();
        ushort id = reader.U16();
        reader.Take(2 * reader.Byte());
        int cursor = reader.Position;
        var columns = new List<ColumnInfo>();
        for (int i = 0; i < count; i++)
        {
            cursor += 3; // aggregate operation and operand
            if (!TdsColumnParser.TryParseColumns(bytes, ref cursor, limit, 1, columns))
                throw new InvalidDataException("Invalid alternate column");
        }
        pos = cursor;
        return (id, columns);
    }

    public (string Type, int Rows) Table()
    {
        var names = new[] { Name(), Name(), Name() };
        string type = string.Join(".", names.Where(n => n.Length > 0));
        int count = U16();
        if (count == ushort.MaxValue) count = 0;
        int cursor = Position;
        var columns = new List<ColumnInfo>();
        if (count > 1024 || !TdsColumnParser.TryParseColumns(data, ref cursor, end, count, columns))
            throw new InvalidDataException("Invalid TVP metadata");
        Position = cursor;
        while (true)
        {
            byte kind = Byte();
            if (kind == 0) break;
            if (kind is not (0x10 or 0x11)) throw new InvalidDataException("Unknown TVP metadata");
            Take(U16() * (kind == 0x10 ? 3 : 2));
        }
        columns.RemoveAll(c => (c.Flags & 0x200) != 0);
        int rows = 0;
        while (true)
        {
            byte marker = Byte();
            if (marker == 0) return (type, rows);
            if (marker != 1 || count == 0) throw new InvalidDataException("Invalid TVP_ROW");
            var (_, size) = TdsColumnParser.ReadRow(data, Position, end, columns);
            Position += size;
            rows++;
        }
    }
}
