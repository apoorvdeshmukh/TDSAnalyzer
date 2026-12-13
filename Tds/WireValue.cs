using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace TDSAnalyzer.Tds;

internal static class WireValue
{
    static WireValue() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    public static string Decimal(byte[] data, int start, int length, byte scale)
    {
        if (length is not (5 or 9 or 13 or 17) || scale > 38 || data[start] > 1)
            throw new InvalidDataException("Invalid numeric length, scale or sign");
        var magnitude = new BigInteger(data.AsSpan(start + 1, length - 1), isUnsigned: true);
        var digits = magnitude.ToString(CultureInfo.InvariantCulture).PadLeft(scale + 1, '0');
        if (scale != 0) digits = digits.Insert(digits.Length - scale, ".");
        return data[start] == 0 && !magnitude.IsZero ? "-" + digits : digits;
    }

    public static byte[]? Plp(byte[] data, ref int pos, int end)
    {
        if (end - pos < 8) throw new InvalidDataException("Truncated PLP length");
        ulong length = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(pos));
        pos += 8;
        if (length == ulong.MaxValue) return null;
        using var result = new MemoryStream();
        while (end - pos >= 4)
        {
            uint n = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos));
            pos += 4;
            if (n == 0)
            {
                if (length != ulong.MaxValue - 1 && length != (ulong)result.Length)
                    throw new InvalidDataException("PLP size mismatch");
                return result.ToArray();
            }
            if (n > end - pos) throw new InvalidDataException("Truncated PLP chunk");
            result.Write(data, pos, (int)n);
            pos += (int)n;
        }
        throw new InvalidDataException("Missing PLP terminator");
    }

    public static int CodePage(byte[] data, int pos)
    {
        uint info = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos));
        if ((info & 0x04000000) != 0) return 65001;
        if (data[pos + 4] == 0)
        {
            try { return CultureInfo.GetCultureInfo((int)(info & 0xfffff)).TextInfo.ANSICodePage; }
            catch (ArgumentException) { return 0; }
        }
        return data[pos + 4] switch
        {
            >= 30 and <= 35 => 437,
            >= 40 and <= 45 or 49 or >= 55 and <= 61 => 850,
            >= 50 and <= 54 or >= 71 and <= 75 or >= 183 and <= 186 or >= 210 and <= 217 => 1252,
            >= 80 and <= 98 => 1250,
            >= 104 and <= 108 => 1251,
            >= 112 and <= 114 or >= 120 and <= 122 or 124 => 1253,
            >= 128 and <= 130 => 1254,
            >= 136 and <= 138 => 1255,
            >= 144 and <= 146 => 1256,
            >= 152 and <= 160 => 1257,
            192 or 193 or 200 => 932,
            194 or 195 or 201 => 949,
            196 or 197 or 202 => 950,
            198 or 199 or 203 => 936,
            >= 204 and <= 206 => 874,
            _ => 0
        };
    }

    public static string Text(ReadOnlySpan<byte> data, int page)
    {
        if (page > 0)
        {
            try
            {
                return Encoding.GetEncoding(page, EncoderFallback.ExceptionFallback,
                DecoderFallback.ExceptionFallback).GetString(data);
            }
            catch (ArgumentException) { }
            catch (NotSupportedException) { }
        }
        return $"<undecoded codepage={page} 0x{Convert.ToHexString(data[..Math.Min(48, data.Length)])}>";
    }
}
