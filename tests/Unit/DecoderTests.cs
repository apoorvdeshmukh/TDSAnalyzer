using System.Buffers.Binary;
using TDSAnalyzer.Proxy;
using TDSAnalyzer.Tds;
using Xunit;

namespace TDSAnalyzer.Tests;

public class DecoderTests
{
    private static byte[] Fixture(string name) =>
        File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", name + ".tdscap"))[13..];

    private static TracePacket Decode(byte[] data) =>
        Assert.Single(new TraceDecoder().Feed(data, 0, data.Length));

    private static byte[] Packet(byte[] body)
    {
        byte[] data = [4, 1, 0, 0, 0, 0, 1, 0, .. body];
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(2), (ushort)data.Length);
        return data;
    }

    private static byte[] Smp(byte id, byte[] body)
    {
        byte[] data = [83, 8, id, 0, 0, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, .. body];
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(4), data.Length);
        return data;
    }

    [Theory]
    [InlineData("amount38","1","112233")]
    [InlineData("big38","12345678901234567890123456789012345678","445566")]
    [InlineData("dto","2024-01-01 05:30:00 +05:30","é")]
    [InlineData("clock7","12:34:56.1234567","2026-01-01 12:34:56.1234567")]
    [InlineData("boxed","17","777777")]
    [InlineData("echoed","STREAM_OK","54321")]
    [InlineData("js","{\"a\":42}","[1, 2, 3]")]
    public void RealResults(string name, string first, string next)
    {
        var packet = Decode(Fixture(name));
        Assert.Equal(new[] { first, next }, packet.Tokens.Single(t => t.Values != null).Values);
        Assert.Equal(packet.Payload.Length, packet.Tokens.Sum(t => t.Length));
    }

    [Fact]
    public void NullAndEmptyAreDifferent()
    {
        var packet = Decode(Fixture("missing"));
        Assert.Equal(new string?[] { null, "NULL", "", "0.0100", "12.3456" }, packet.Tokens[1].Values);
        Assert.Contains(TraceRenderer.Render(packet, "test"), line => line.Contains("\"NULL\"") && line.Contains("\"\""));
    }

    [Fact]
    public void EverySplitAndCoalescedTail()
    {
        var p = Fixture("int42");
        for (int i = 1; i < p.Length; i++)
        {
            var stream = new TraceDecoder();
            Assert.Empty(stream.Feed(p, 0, i));
            byte[] tail = [..p[i..], ..p];
            var packets = stream.Feed(tail, 0, tail.Length);
            Assert.Equal(2, packets.Count);
            Assert.All(packets, x => Assert.Equal("42", x.Tokens[1].Values![0]));
            Assert.Empty(stream.Finish());
        }
    }

    [Fact]
    public async Task InterleavedSessionFrames()
    {
        var p = Fixture("int42");
        byte[] bytes = [..Smp(1,p[..6]), ..Smp(2,p), ..Smp(1,p[6..])];
        var stream = new TraceDecoder();
        var packets = bytes.SelectMany(b => stream.Feed([b],0,1)).ToArray();
        Assert.Equal(new ushort?[] { 2, 1 }, packets.Select(t => t.Sid));
        Assert.All(packets, x => Assert.Equal("42", x.Tokens[1].Values![0]));
        using var target = new RecordingStream();
        var writer = new FrameWriter();
        await writer.WriteAsync(target, bytes.AsMemory(0, 5), default);
        await writer.WriteAsync(target, bytes.AsMemory(5), default);
        Assert.Equal(bytes, target.ToArray());
        Assert.Equal(new[] {5,17,57,51}, target.Writes);
    }

    private sealed class RecordingStream : MemoryStream
    {
        public List<int> Writes { get; } = [];
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        {
            Writes.Add(buffer.Length);
            return base.WriteAsync(buffer, token);
        }
    }

    [Theory]
    [InlineData("rpc-null","NULL")]
    [InlineData("rpc-empty","''")]
    [InlineData("rpc-known","'A'")]
    [InlineData("rpc-unknown","'A'")]
    public void PlpPreservesFollowingParameter(string name,string expected)
    {
        var lines = Decode(Fixture(name)).Details;
        Assert.Contains(lines, s => s.EndsWith("@s nvarchar(max) = " + expected));
        Assert.Contains(lines, s => s.EndsWith("@i int = 42"));
    }

    [Fact]
    public void RpcBatchAndHeaderFlags()
    {
        Assert.Equal(new[]{"RPC: p","RPC: q"},Decode(Fixture("rpc-batch")).Details.Select(x=>x.Trim()));
        var header = Decode(Fixture("reset-eom")).Header!;
        Assert.Contains("RESETCONNECTION", header.StatusText);
        Assert.True(header.IsEndOfMessage);
        Assert.Contains(Decode(Fixture("attention")).Details,s=>s.Contains("Attention"));
    }

    [Fact]
    public void DoneUsesNegotiatedVersionAndValidity()
    {
        Assert.Null(Decode(Fixture("no-count")).Tokens.Single().Count);
        Assert.Equal(0UL,Decode(Fixture("zero-count")).Tokens.Single().Count);
        var data = Fixture("legacy-done");
        var stream = new TraceDecoder(new TdsSession {Version=0x71000001});
        Assert.Equal(new ulong?[]{1,2},stream.Feed(data,0,data.Length).Single().Tokens.Select(t=>t.Count));
    }

    [Theory]
    [InlineData("7901000000","RETURNSTATUS")]
    [InlineData("7801000200","OFFSET")]
    [InlineData("810000","COLMETADATA")]
    [InlineData("A4040001017800","TABNAME")]
    [InlineData("A50300010100","COLINFO")]
    [InlineData("A902000100","ORDER")]
    [InlineData("AA0E000100000001100000000001000000","ERROR")]
    [InlineData("AB0E000100000001000000000001000000","INFO")]
    [InlineData("AC000000010000000000002604042A000000","RETURNVALUE")]
    [InlineData("AD0A0001740000040011000000","LOGINACK")]
    [InlineData("AE0A0100000001FF","FEATUREEXTACK")]
    [InlineData("E3070001016100016200","ENVCHANGE")]
    [InlineData("E4050000000100000001","SESSIONSTATE")]
    [InlineData("ED02000102","SSPI")]
    [InlineData("EE0400000000000000","FEDAUTHINFO")]
    [InlineData("FD110000000100000000000000","DONE")]
    [InlineData("FE110000000100000000000000","DONEPROC")]
    [InlineData("FF110000000100000000000000","DONEINPROC")]
    public void TokenLeavesSentinelAligned(string hex,string name)
    {
        byte[] token = Convert.FromHexString(hex);
        var e = Decode(Packet([..token,..Fixture("zero-count")[8..]]));
        Assert.Equal(2,e.Tokens.Count);
        Assert.Equal(name,TdsTokenType.GetName(e.Tokens[0].Type));
        Assert.Equal(token.Length,e.Tokens[0].Length);
        Assert.Equal(token.Length,e.Tokens[1].Offset);
        Assert.Equal(0UL,e.Tokens[1].Count);
    }

    [Theory]
    [InlineData(0x88)]
    [InlineData(0xD3)]
    [InlineData(0xA3)]
    public void UnsupportedGrammarStops(int type)
    {
        var packet=Decode(Packet([(byte)type,..Fixture("zero-count")[8..]]));
        Assert.Empty(packet.Tokens);
        Assert.Contains(packet.Details, s=>s.Contains("unsupported") || s.Contains("not decoded"));
    }

    [Fact]
    public void AlternateColumnsAndRows()
    {
        byte[] b = [..Fixture("int42")[8..22],
            0x88,1,0,2,0,0,0x4D,1,0, 0,0,0,0,0,0,0x38,1,65,0,
            0xD3,2,0,99,0,0,0, ..Fixture("zero-count")[8..]];
        var result = Decode(Packet(b));
        Assert.Equal(new byte[]{0x81,0x88,0xD3,0xFD},result.Tokens.Select(t=>t.Type));
        Assert.Equal("99",result.Tokens[2].Values![0]);
        Assert.Equal("A",result.Tokens[2].Columns![0].Name);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void NegotiatedClassification(byte version)
    {
        byte[] rank = version == 2 ? [10,0,0,0] : [];
        byte[] b = [0xAE,9,2,0,0,0,version,1,0xFF, ..Fixture("int42")[8..22],
            0xA3,1,0,1,65,0,0,0,0,..rank,1,0,1,0,0,0,255,255,..rank,..Fixture("int42")[22..]];
        var result = Decode(Packet(b));
        Assert.Equal(0xA3,result.Tokens[2].Type);
        Assert.Equal("42",result.Tokens[3].Values![0]);
        Assert.Equal(1UL,result.Tokens[4].Count);
    }

    [Fact]
    public void TableParameterFollowedByScalar()
    {
        byte[] rpc = [..Fixture("rpc-known")[..36], 0,0,0xF3,0,0,1,84,0,
            1,0,0,0,0,0,0,0,0x26,4,0,0,1,4,42,0,0,0,0,
            2,64,0,105,0,0,0x26,4,4,42,0,0,0];
        BinaryPrimitives.WriteUInt16BigEndian(rpc.AsSpan(2),(ushort)rpc.Length);
        var e=Decode(rpc);
        Assert.Contains(e.Details,d=>d.Contains("TVP T = 1 row"));
        Assert.Contains(e.Details,d=>d.Contains("@i int = 42"));
    }

    [Fact]
    public void NbcRowTokenWithSentinel()
    {
        var p = Decode(Packet([..Fixture("int42")[8..22],0xD2,1,..Fixture("zero-count")[8..]]));
        Assert.Null(p.Tokens[1].Values![0]);
        Assert.Equal(0UL,p.Tokens[2].Count);
    }

    [Fact]
    public void TruncationAndBadLengthsStayLocal()
    {
        foreach (var name in new[]{"int42","rpc-unknown","big38","missing","js"})
        {
            var p=Fixture(name);
            for(int i=1;i<p.Length;i++)
            {
                var decoder=new TraceDecoder();
                Assert.Empty(decoder.Feed(p,0,i));
                Assert.Single(decoder.Finish());
                if(i>=8)
                {
                    var shortPacket=p[..i];
                    BinaryPrimitives.WriteUInt16BigEndian(shortPacket.AsSpan(2),(ushort)i);
                    Assert.NotNull(Decode(shortPacket).Header);
                }
            }
        }
        var bad=Decode(Packet([0xE4,255,255,255,255]));
        Assert.Contains(bad.Details,x=>x.Contains("truncated"));
    }

    [Fact]
    public void ViewsShareOneDecodedResult()
    {
        var p=Decode(Fixture("int42"));
        Assert.Contains(TraceRenderer.Render(p,"C1"),s=>s.Contains("+000E  6 B  ROW"));
        Assert.Contains("count=1",Assert.Single(TraceRenderer.Render(p,"C1",view:TraceFormat.Timeline)));
        var exchange=TraceRenderer.Render(p,"C1",view:TraceFormat.Exchange).ToArray();
        Assert.Contains(exchange,s=>s.Contains("| 42"));
        Assert.DoesNotContain(exchange,s=>s.Contains("Header"));
    }

    [Theory]
    [InlineData("split-header","| 42")]
    [InlineData("split-payload","| 42")]
    [InlineData("two-packets","| 42")]
    [InlineData("decimal28","| 1 ")]
    [InlineData("decimal38","| 1 ")]
    [InlineData("offset","05:30:00 +05:30")]
    [InlineData("cp1252","é")]
    [InlineData("legacy-done","ambiguous DONE")]
    public async Task Replay(string name,string expected)
    {
        using var result = new StringWriter();
        var saved = Console.Out;
        try
        {
            Console.SetOut(result);
            await DumpReader.ReadDumpAsync(Path.Combine(AppContext.BaseDirectory,"Fixtures",name+".tdscap"), true,false);
        }
        finally { Console.SetOut(saved); }
        Assert.Contains(expected,result.ToString());
    }

    [Theory]
    [InlineData("3C0000000040E20100","12.3456")]
    [InlineData("7A40E20100","12.3456")]
    [InlineData("6E08080000000040E20100","12.3456")]
    [InlineData("6A050904050164000000","0.0100")]
    [InlineData("A70A0009040000340100E9","'é'")]
    [InlineData("A7FFFF0904000434FEFFFFFFFFFFFFFF01000000C301000000A900000000","'é'")]
    public void SharedRpcAndReturnValues(string encoded,string expected)
    {
        var value = Convert.FromHexString(encoded);
        byte[] rpc = [..Fixture("rpc-known")[..36],0,0,..value,2,64,0,105,0,0,0x26,4,4,42,0,0,0];
        BinaryPrimitives.WriteUInt16BigEndian(rpc.AsSpan(2),(ushort)rpc.Length);
        var request = Decode(rpc);
        Assert.Contains(request.Details,d=>d.EndsWith("= "+expected));
        Assert.Contains(request.Details,d=>d.Contains("@i int = 42"));
        var result=Decode(Packet([0xAC,0,0,0,1,0,0,0,0,0,0,..value,..Fixture("zero-count")[8..]]));
        Assert.Contains(result.Details,d=>d.Contains(expected));
        Assert.Equal(0UL,result.Tokens.Last().Count);
    }

    [Fact]
    public void NbcRowCrossesBitmapBoundary()
    {
        var columns = Enumerable.Range(0,9).Select(i=>new ColumnInfo { TypeByte=0x30 }).ToList();
        var (values,n)=TdsColumnParser.ReadNbcRow([0xff,0,42],0,3,columns);
        Assert.All(values[..8], Assert.Null);
        Assert.Equal("42", values[8]);
        Assert.Equal(3,n);
    }
}
