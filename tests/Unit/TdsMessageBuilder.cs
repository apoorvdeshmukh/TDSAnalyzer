using System.Buffers.Binary;
using System.Text;
using static TDSAnalyzer.Tests.SqlValue;

namespace TDSAnalyzer.Tests;

// Test-side constants are independent of the decoder. See MS-TDS 2.2.7.
public enum Token : byte
{
    OFFSET = 0x78, RETURNSTATUS = 0x79, COLMETADATA = 0x81, ALTMETADATA = 0x88,
    DATACLASSIFICATION = 0xA3, TABNAME = 0xA4, COLINFO = 0xA5, ORDER = 0xA9,
    ERROR = 0xAA, INFO = 0xAB, RETURNVALUE = 0xAC, LOGINACK = 0xAD, FEATUREEXTACK = 0xAE,
    ROW = 0xD1, NBCROW = 0xD2, ALTROW = 0xD3, ENVCHANGE = 0xE3, SESSIONSTATE = 0xE4,
    SSPI = 0xED, FEDAUTHINFO = 0xEE, DONE = 0xFD, DONEPROC = 0xFE, DONEINPROC = 0xFF
}

internal static class Wire
{
    internal const uint Tds71 = 0x71000001;

    internal static byte[] Packet(byte[] body, byte type = 4, byte status = 1, byte id = 1)
    {
        byte[] data = [type, status, 0, 0, 0, 0, id, 0, .. body];
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(2), checked((ushort)data.Length));
        return data;
    }

    internal static byte[] Smp(byte id, byte[] body) => Bytes(w =>
    {
        w.Write((byte)'S');
        w.Write((byte)8);
        w.Write((ushort)id);
        w.Write(body.Length + 16);
        w.Write(1);
        w.Write(4);
        w.Write(body);
    });

    internal static void Name(this BinaryWriter w, string value)
    {
        w.Write(checked((byte)value.Length));
        w.Write(Encoding.Unicode.GetBytes(value));
    }

    internal static byte[] Headers() => Bytes(w =>
    {
        w.Write(22);
        w.Write(18);
        w.Write((ushort)2);
        w.Write(0L);
        w.Write(1);
    });

    internal static byte[] Batch(string sql, bool reset) =>
        Packet([.. Headers(), .. Encoding.Unicode.GetBytes(sql)], type: 1, status: reset ? (byte)9 : (byte)1);
    internal static byte[] Attention() => Packet([], type: 6);

    internal static void Column(this BinaryWriter w, string name, byte[] type, ushort flags = 1)
    {
        w.Write(0);
        w.Write(flags);
        w.Write(type);
        w.Name(name);
    }
}

internal sealed class TdsMessageBuilder
{
    private readonly List<byte> body = [];
    internal int Length => body.Count;
    internal byte[] Build() => Wire.Packet(body.ToArray());

    private TdsMessageBuilder Add(Token token, Action<BinaryWriter> write)
    {
        body.Add((byte)token);
        body.AddRange(Bytes(write));
        return this;
    }

    internal TdsMessageBuilder Done(ulong? count = null, bool more = false, bool legacy = false,
        Token kind = Token.DONE) => Add(kind, w =>
    {
        w.Write((ushort)((count.HasValue ? 16 : 0) | (more ? 1 : 0)));
        w.Write((ushort)193);
        if (legacy) w.Write(checked((uint)(count ?? 0)));
        else w.Write(count ?? 0);
    });

    internal TdsMessageBuilder Metadata(params (string Name, SqlValue Value)[] columns) =>
        Add(Token.COLMETADATA, w =>
        {
            w.Write(checked((ushort)columns.Length));
            foreach (var (name, value) in columns) w.Column(name, value.TypeInfo);
        });

    internal TdsMessageBuilder Row(params SqlValue[] values) =>
        Add(Token.ROW, w => { foreach (var value in values) w.Write(value.Data); });

    internal TdsMessageBuilder NbcRow(params SqlValue[] values) => Add(Token.NBCROW, w =>
    {
        var bitmap = new byte[(values.Length + 7) / 8];
        for (int i = 0; i < values.Length; i++)
            if (values[i].IsNull) bitmap[i / 8] |= (byte)(1 << (i % 8));
        w.Write(bitmap);
        foreach (var value in values.Where(v => !v.IsNull)) w.Write(value.Data);
    });

    internal static byte[] Result(params (string Name, SqlValue Value)[] columns) =>
        new TdsMessageBuilder().Metadata(columns).Row(columns.Select(c => c.Value).ToArray()).Done(1).Build();

    internal TdsMessageBuilder ReturnValue(SqlValue value) => Add(Token.RETURNVALUE, w =>
    {
        w.Write((ushort)0);
        w.Name("");
        w.Write((byte)1);
        w.Write(0);
        w.Write((ushort)0);
        w.Write(value.TypeInfo);
        w.Write(value.Data);
    });

    internal TdsMessageBuilder Alternate(ushort id, string name, int value) =>
        Add(Token.ALTMETADATA, w =>
        {
            w.Write((ushort)1);
            w.Write(id);
            w.Write((byte)0); // No BY columns
            w.Write((byte)0x4D);
            w.Write((ushort)1);
            w.Column(name, [0x38], flags: 0);
        }).Add(Token.ALTROW, w => { w.Write(id); w.Write(value); });

    private TdsMessageBuilder Feature(byte id, params byte[] data) => Add(Token.FEATUREEXTACK, w =>
    {
        w.Write(id);
        w.Write(data.Length);
        w.Write(data);
        w.Write(byte.MaxValue);
    });

    internal TdsMessageBuilder ClassificationFeature(byte version) => Feature(9, version, 1);

    internal TdsMessageBuilder Classification(byte version) => Add(Token.DATACLASSIFICATION, w =>
    {
        w.Write((ushort)1);
        w.Name("A");
        w.Name("");
        w.Write((ushort)0);
        if (version == 2) w.Write(10);
        w.Write((ushort)1);
        w.Write((ushort)1);
        w.Write((ushort)0);
        w.Write(ushort.MaxValue);
        if (version == 2) w.Write(10);
    });

    internal TdsMessageBuilder Incomplete(Token token) => Add(token, _ => { });
    internal TdsMessageBuilder OversizedState() => Add(Token.SESSIONSTATE, w => w.Write(uint.MaxValue));

    private TdsMessageBuilder Sized(Token token, Action<BinaryWriter> payload) => Add(token, w =>
    {
        var data = Bytes(payload);
        if (token is Token.SESSIONSTATE or Token.FEDAUTHINFO) w.Write(data.Length);
        else w.Write(checked((ushort)data.Length));
        w.Write(data);
    });

    internal TdsMessageBuilder Sample(Token token) => token switch
    {
        Token.RETURNSTATUS => Add(token, w => w.Write(1)),
        Token.OFFSET => Add(token, w => { w.Write((ushort)1); w.Write((ushort)2); }),
        Token.COLMETADATA => Metadata(),
        Token.TABNAME => Sized(token, w => { w.Write((byte)1); w.Write((ushort)1); w.Write((ushort)'x'); }),
        Token.COLINFO => Sized(token, w => { w.Write((byte)1); w.Write((byte)1); w.Write((byte)0); }),
        Token.ORDER => Sized(token, w => w.Write((ushort)1)),
        Token.ERROR or Token.INFO => Sized(token, w =>
        {
            w.Write(1);
            w.Write((byte)1);
            w.Write((byte)(token == Token.ERROR ? 16 : 0));
            w.Write((ushort)0);
            w.Name("");
            w.Name("");
            w.Write(1);
        }),
        Token.RETURNVALUE => ReturnValue(Int(42)),
        Token.LOGINACK => Sized(token, w =>
        {
            w.Write((byte)1);
            w.Write(BinaryPrimitives.ReverseEndianness(0x74000004));
            w.Name("");
            w.Write((byte)17);
            w.Write((byte)0);
            w.Write((ushort)0);
        }),
        Token.FEATUREEXTACK => Feature(10, 1),
        Token.ENVCHANGE => Sized(token, w => { w.Write((byte)1); w.Name("a"); w.Name("b"); }),
        Token.SESSIONSTATE => Sized(token, w => { w.Write(1); w.Write((byte)1); }),
        Token.SSPI => Sized(token, w => w.Write((ushort)513)),
        Token.FEDAUTHINFO => Sized(token, w => w.Write(0)),
        Token.DONE or Token.DONEPROC or Token.DONEINPROC => Done(1, more: true, kind: token),
        _ => throw new ArgumentOutOfRangeException(nameof(token))
    };
}

internal sealed class TdsRpcBuilder
{
    private readonly List<byte> body = [.. Wire.Headers()];

    internal TdsRpcBuilder Call(string procedure)
    {
        if (body.Count > Wire.Headers().Length) body.Add(byte.MaxValue);
        body.AddRange(Bytes(w =>
        {
            w.Write(checked((ushort)procedure.Length));
            w.Write(Encoding.Unicode.GetBytes(procedure));
            w.Write((ushort)0);
        }));
        return this;
    }

    internal TdsRpcBuilder Parameter(string name, SqlValue value)
    {
        body.AddRange(Bytes(w =>
        {
            w.Name(name);
            w.Write((byte)0);
            w.Write(value.TypeInfo);
            w.Write(value.Data);
        }));
        return this;
    }

    internal TdsRpcBuilder IntTable(string name, string type, params int[] rows) =>
        Parameter(name, new SqlValue(Bytes(w =>
        {
            w.Write((byte)0xF3);
            w.Name("");
            w.Name("");
            w.Name(type);
            w.Write((ushort)1);
            w.Column("", Int(null).TypeInfo, flags: 0);
            w.Write((byte)0);
        }), Bytes(w =>
        {
            foreach (int row in rows) { w.Write((byte)1); w.Write(Int(row).Data); }
            w.Write((byte)0);
        })));

    internal byte[] Build() => Wire.Packet(body.ToArray(), type: 3);
}
