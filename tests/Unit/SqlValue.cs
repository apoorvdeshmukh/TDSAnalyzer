using System.Numerics;
using System.Text;

namespace TDSAnalyzer.Tests;

// Independent MS-TDS TYPE_INFO and value writers. Metadata and row data travel separately.
internal sealed record SqlValue(byte[] TypeInfo, byte[] Data, bool IsNull = false)
{
    internal static byte[] Bytes(Action<BinaryWriter> write)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        write(writer);
        return stream.ToArray();
    }

    internal static SqlValue Int(int? value) => new([0x26, 4],
        value is int n ? Bytes(w => { w.Write((byte)4); w.Write(n); }) : [0], value is null);

    internal static SqlValue VariantInt(int value) => new([0x62, 73, 31, 0, 0],
        Bytes(w => { w.Write(6); w.Write((byte)0x38); w.Write((byte)0); w.Write(value); }));

    internal static SqlValue Decimal(BigInteger unscaled, byte precision, byte scale = 0, bool compact = false)
    {
        static byte Width(int digits) => digits switch { <= 9 => 5, <= 19 => 9, <= 28 => 13, _ => 17 };
        byte maximum = Width(precision);
        byte length = compact ? Width(BigInteger.Abs(unscaled).ToString().Length) : maximum;
        var data = new byte[length + 1];
        data[0] = length;
        data[1] = (byte)(unscaled.Sign < 0 ? 0 : 1);
        if (!BigInteger.Abs(unscaled).TryWriteBytes(data.AsSpan(2), out _, isUnsigned: true))
            throw new ArgumentOutOfRangeException(nameof(unscaled));
        return new([0x6A, maximum, precision, scale], data);
    }

    internal static SqlValue Money(decimal value, bool nullable = false)
    {
        long scaled = checked((long)(value * 10000));
        return new(nullable ? [0x6E, 8] : [0x3C], Bytes(w =>
        {
            if (nullable) w.Write((byte)8);
            w.Write((int)(scaled >> 32));
            w.Write((uint)scaled);
        }));
    }

    internal static SqlValue SmallMoney(decimal value) =>
        new([0x7A], Bytes(w => w.Write(checked((int)(value * 10000)))));

    private static byte[] ShortString(byte[] data) =>
        Bytes(w => { w.Write(checked((ushort)data.Length)); w.Write(data); });

    internal static SqlValue NVarChar(string value) =>
        new([0xE7, 100, 0, 9, 4, 0, 0, 52], ShortString(Encoding.Unicode.GetBytes(value)));

    internal static SqlValue Varchar1252(string value)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        return new([0xA7, 10, 0, 9, 4, 0, 0, 52], ShortString(Encoding.GetEncoding(1252).GetBytes(value)));
    }

    private static byte[] Plp(byte[]? data, bool unknown, int chunkSize = int.MaxValue) => Bytes(w =>
    {
        if (data == null) { w.Write(-1L); return; }
        w.Write(unknown ? -2L : data.LongLength);
        foreach (var chunk in data.Chunk(Math.Min(chunkSize, Math.Max(1, data.Length))))
        {
            w.Write(chunk.Length);
            w.Write(chunk);
        }
        w.Write(0);
    });

    internal static SqlValue NVarCharMax(string? value, bool unknownLength = false) =>
        new([0xE7, 255, 255, 9, 4, 0, 0, 52],
            Plp(value == null ? null : Encoding.Unicode.GetBytes(value), unknownLength), value == null);

    internal static SqlValue Utf8Max(string value, int chunkSize) =>
        new([0xA7, 255, 255, 9, 4, 0, 4, 52], Plp(Encoding.UTF8.GetBytes(value), true, chunkSize));

    internal static SqlValue Json(string value) => new([0xF4], Plp(Encoding.UTF8.GetBytes(value), true));

    internal static SqlValue Vector(params float[] values)
    {
        ushort size = checked((ushort)(8 + values.Length * sizeof(float)));
        return new(Bytes(w => { w.Write((byte)0xF5); w.Write(size); w.Write((byte)0); }), Bytes(w =>
        {
            w.Write(size);
            w.Write((ushort)0x01A9);
            w.Write((ushort)values.Length);
            w.Write(0);
            foreach (float value in values) w.Write(value);
        }));
    }

    private static byte[] LowBytes(long number, int width) => Bytes(w => w.Write(number))[..width];

    internal static SqlValue Time(TimeOnly time) => new([0x29, 7], [5, .. LowBytes(time.Ticks, 5)]);
    internal static SqlValue DateTime2(DateTime date) => new([0x2A, 7],
        [8, .. LowBytes(date.TimeOfDay.Ticks, 5), .. LowBytes(DateOnly.FromDateTime(date).DayNumber, 3)]);
    internal static SqlValue Offset(DateTimeOffset date) => new([0x2B, 0],
        [8, ..LowBytes((long)date.UtcDateTime.TimeOfDay.TotalSeconds, 3),
            ..LowBytes(DateOnly.FromDateTime(date.UtcDateTime).DayNumber, 3),
            ..LowBytes((long)date.Offset.TotalMinutes, 2)]);
}
