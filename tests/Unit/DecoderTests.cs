using System.Buffers.Binary;
using TDSAnalyzer.Proxy;
using TDSAnalyzer.Tds;
using Xunit;
using System.Numerics;
using static TDSAnalyzer.Tests.SqlValue;
using static TDSAnalyzer.Tests.TdsMessageBuilder;
using static TDSAnalyzer.Tests.Wire;

namespace TDSAnalyzer.Tests;

public class DecoderTests
{
    private const string Big = "12345678901234567890123456789012345678";
    private static byte[] Answer() => Result(("x", Int(42)));
    private static byte[] Legacy() => new TdsMessageBuilder().Done(1, more: true, legacy: true).Done(2, legacy: true).Build();
    private static byte[] Missing() => Result(("missing", Int(null)), ("literal", NVarChar("NULL")),
        ("empty", NVarChar("")), ("amount", Decimal(100, 12, 4, compact: true)), ("cash", Money(12.3456m, nullable: true)));
    private static byte[] JsonVector() => Result(("js", Json("""{"a":42}""")), ("vec", Vector(1, 2, 3)));
    private static SqlValue LocalTime() => Offset(new DateTimeOffset(2024, 1, 1, 5, 30, 0, TimeSpan.FromMinutes(330)));
    private static byte[] Rpc(SqlValue value) => new TdsRpcBuilder().Call("p")
        .Parameter("@s", value).Parameter("@i", Int(42)).Build();

    private static TracePacket Decode(byte[] data) =>
        Assert.Single(new TraceDecoder().Feed(data, 0, data.Length));

    [Fact]
    public void CompactDecimal38()
    {
        Check(Result(("amount", Decimal(1, 38, compact: true)), ("tail", Int(112233))), "1", "112233");
    }

    [Fact]
    public void FullDecimal38()
    {
        Check(Result(("big", Decimal(BigInteger.Parse(Big), 38)), ("tail", Int(445566))), Big, "445566");
    }

    [Fact]
    public void DateTimeOffsetAndCodePage()
    {
        Check(Result(("dto", LocalTime()), ("cp", Varchar1252("é"))), "2024-01-01 05:30:00 +05:30", "é");
    }

    [Fact]
    public void SevenDigitClockAndDate()
    {
        var clock = new TimeOnly(12, 34, 56).Add(TimeSpan.FromTicks(1234567));
        Check(Result(("clock", Time(clock)), ("stamp", DateTime2(new DateOnly(2026, 1, 1).ToDateTime(clock)))),
            "12:34:56.1234567", "2026-01-01 12:34:56.1234567");
    }

    [Fact]
    public void BoxedInt()
    {
        Check(Result(("boxed", VariantInt(17)), ("tail", Int(777777))), "17", "777777");
    }

    [Fact]
    public void StreamedText()
    {
        Check(Result(("echo", NVarCharMax("STREAM_OK")), ("next", Int(54321))), "STREAM_OK", "54321");
    }

    [Fact]
    public void JsonAndVector()
    {
        Check(JsonVector(), """{"a":42}""", "[1, 2, 3]");
    }

    private static void Check(byte[] bytes, params string[] expected)
    {
        var packet = Decode(bytes);
        Assert.Equal(expected, packet.Tokens.Single(t => t.Values != null).Values);
        Assert.Equal(packet.Payload.Length, packet.Tokens.Sum(t => t.Length));
    }

    [Fact]
    public void NullAndEmptyAreDifferent()
    {
        var packet = Decode(Missing());
        Assert.Equal(new string?[] { null, "NULL", "", "0.0100", "12.3456" }, packet.Tokens[1].Values);
        Assert.Contains(TraceRenderer.Render(packet, "test"), line => line.Contains("\"NULL\"") && line.Contains("\"\""));
    }

    [Fact]
    public void EverySplitAndCoalescedTail()
    {
        var p = Answer();
        for (int i = 1; i < p.Length; i++)
        {
            var stream = new TraceDecoder();
            Assert.Empty(stream.Feed(p, 0, i));
            byte[] tail = [.. p[i..], .. p];
            var packets = stream.Feed(tail, 0, tail.Length);
            Assert.Equal(2, packets.Count);
            Assert.All(packets, x => Assert.Equal("42", x.Tokens[1].Values![0]));
            Assert.Empty(stream.Finish());
        }
    }

    [Fact]
    public async Task InterleavedSessionFrames()
    {
        var p = Answer();
        byte[] bytes = [.. Smp(1, p[..6]), .. Smp(2, p), .. Smp(1, p[6..])];
        var stream = new TraceDecoder();
        var packets = bytes.SelectMany(b => stream.Feed([b], 0, 1)).ToArray();
        Assert.Equal(new ushort?[] { 2, 1 }, packets.Select(t => t.Sid));
        Assert.All(packets, x => Assert.Equal("42", x.Tokens[1].Values![0]));
        using var target = new RecordingStream();
        var writer = new FrameWriter();
        await writer.WriteAsync(target, bytes.AsMemory(0, 5), default);
        await writer.WriteAsync(target, bytes.AsMemory(5), default);
        Assert.Equal(bytes, target.ToArray());
        Assert.Equal(new[] { 5, 17, 57, 51 }, target.Writes);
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
    [InlineData(null, false, "NULL")]
    [InlineData("", false, "''")]
    [InlineData("A", false, "'A'")]
    [InlineData("A", true, "'A'")]
    public void PlpPreservesFollowingParameter(string? text, bool unknown, string expected)
    {
        var lines = Decode(Rpc(NVarCharMax(text, unknown))).Details;
        Assert.Contains(lines, s => s.EndsWith("@s nvarchar(max) = " + expected));
        Assert.Contains(lines, s => s.EndsWith("@i int = 42"));
    }

    [Fact]
    public void RpcBatchAndHeaderFlags()
    {
        Assert.Equal(new[] { "RPC: p", "RPC: q" }, Decode(new TdsRpcBuilder().Call("p").Call("q").Build()).Details.Select(x => x.Trim()));
        var header = Decode(Batch("SELECT 42", reset: true)).Header!;
        Assert.Contains("RESETCONNECTION", header.StatusText);
        Assert.True(header.IsEndOfMessage);
        Assert.Contains(Decode(Attention()).Details, s => s.Contains("Attention"));
    }

    [Fact]
    public void DoneUsesNegotiatedVersionAndValidity()
    {
        Assert.Null(Decode(new TdsMessageBuilder().Done().Build()).Tokens.Single().Count);
        Assert.Equal(0UL, Decode(new TdsMessageBuilder().Done(0).Build()).Tokens.Single().Count);
        var data = Legacy();
        var stream = new TraceDecoder(new TdsSession { Version = Tds71 });
        Assert.Equal(new ulong?[] { 1, 2 }, stream.Feed(data, 0, data.Length).Single().Tokens.Select(t => t.Count));
    }

    [Theory]
    [InlineData(Token.RETURNSTATUS)]
    [InlineData(Token.OFFSET)]
    [InlineData(Token.COLMETADATA)]
    [InlineData(Token.TABNAME)]
    [InlineData(Token.COLINFO)]
    [InlineData(Token.ORDER)]
    [InlineData(Token.ERROR)]
    [InlineData(Token.INFO)]
    [InlineData(Token.RETURNVALUE)]
    [InlineData(Token.LOGINACK)]
    [InlineData(Token.FEATUREEXTACK)]
    [InlineData(Token.ENVCHANGE)]
    [InlineData(Token.SESSIONSTATE)]
    [InlineData(Token.SSPI)]
    [InlineData(Token.FEDAUTHINFO)]
    [InlineData(Token.DONE)]
    [InlineData(Token.DONEPROC)]
    [InlineData(Token.DONEINPROC)]
    public void TokenLeavesSentinelAligned(Token token)
    {
        var builder = new TdsMessageBuilder().Sample(token);
        int length = builder.Length;
        var e = Decode(builder.Done(0).Build());
        Assert.Equal(2, e.Tokens.Count);
        Assert.Equal(token.ToString(), TdsTokenType.GetName(e.Tokens[0].Type));
        Assert.Equal(length, e.Tokens[0].Length);
        Assert.Equal(length, e.Tokens[1].Offset);
        Assert.Equal(0UL, e.Tokens[1].Count);
    }

    [Theory]
    [InlineData(Token.ALTMETADATA)]
    [InlineData(Token.ALTROW)]
    [InlineData(Token.DATACLASSIFICATION)]
    public void UnsupportedGrammarStops(Token type)
    {
        var packet = Decode(new TdsMessageBuilder().Incomplete(type).Done(0).Build());
        Assert.Empty(packet.Tokens);
        Assert.Contains(packet.Details, s => s.Contains("unsupported") || s.Contains("not decoded"));
    }

    [Fact]
    public void AlternateColumnsAndRows()
    {
        var result = Decode(new TdsMessageBuilder().Metadata(("x", Int(42))).Alternate(2, "A", 99).Done(0).Build());
        Assert.Equal(new[] { Token.COLMETADATA, Token.ALTMETADATA, Token.ALTROW, Token.DONE },
            result.Tokens.Select(t => (Token)t.Type));
        Assert.Equal("99", result.Tokens[2].Values![0]);
        Assert.Equal("A", result.Tokens[2].Columns![0].Name);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void NegotiatedClassification(byte version)
    {
        var result = Decode(new TdsMessageBuilder().ClassificationFeature(version)
            .Metadata(("x", Int(42))).Classification(version).Row(Int(42)).Done(1).Build());
        Assert.Equal(Token.DATACLASSIFICATION, (Token)result.Tokens[2].Type);
        Assert.Equal("42", result.Tokens[3].Values![0]);
        Assert.Equal(1UL, result.Tokens[4].Count);
    }

    [Fact]
    public void TableParameterFollowedByScalar()
    {
        var rpc = new TdsRpcBuilder().Call("p").IntTable("", "T", 42).Parameter("@i", Int(42)).Build();
        var e = Decode(rpc);
        Assert.Contains(e.Details, d => d.Contains("TVP T = 1 row"));
        Assert.Contains(e.Details, d => d.Contains("@i int = 42"));
    }

    [Fact]
    public void NbcRowTokenWithSentinel()
    {
        var p = Decode(new TdsMessageBuilder().Metadata(("x", Int(null))).NbcRow(Int(null)).Done(0).Build());
        Assert.Null(p.Tokens[1].Values![0]);
        Assert.Equal(0UL, p.Tokens[2].Count);
    }

    [Fact]
    public void TruncationAndBadLengthsStayLocal()
    {
        foreach (var p in new[] { Answer(), Rpc(NVarCharMax("A", true)),
            Result(("big", Decimal(BigInteger.Parse(Big), 38)), ("tail", Int(445566))), Missing(), JsonVector() })
        {
            for (int i = 1; i < p.Length; i++)
            {
                var decoder = new TraceDecoder();
                Assert.Empty(decoder.Feed(p, 0, i));
                Assert.Single(decoder.Finish());
                if (i >= 8)
                {
                    var shortPacket = p[..i];
                    BinaryPrimitives.WriteUInt16BigEndian(shortPacket.AsSpan(2), (ushort)i);
                    Assert.NotNull(Decode(shortPacket).Header);
                }
            }
        }
        var bad = Decode(new TdsMessageBuilder().OversizedState().Build());
        Assert.Contains(bad.Details, x => x.Contains("truncated"));
    }

    [Fact]
    public void ViewsShareOneDecodedResult()
    {
        var p = Decode(Answer());
        Assert.Contains(TraceRenderer.Render(p, "C1"), s => s.Contains("+000E  6 B  ROW"));
        Assert.Contains("count=1", Assert.Single(TraceRenderer.Render(p, "C1", view: TraceFormat.Timeline)));
        var exchange = TraceRenderer.Render(p, "C1", view: TraceFormat.Exchange).ToArray();
        Assert.Contains(exchange, s => s.Contains("| 42"));
        Assert.DoesNotContain(exchange, s => s.Contains("Header"));
    }

    [Fact]
    public async Task ReplaySplitHeader()
    {
        var p = Answer();
        await CheckReplay("| 42", p[..5], p[5..]);
    }

    [Fact]
    public async Task ReplaySplitBody()
    {
        var p = Answer();
        await CheckReplay("| 42", p[..19], p[19..]);
    }

    [Fact]
    public async Task ReplayTwoPackets()
    {
        var p = Answer();
        await CheckReplay("| 42", Packet(p[8..24], status: 0), Packet(p[24..], id: 2));
    }

    [Fact]
    public async Task ReplayDecimal28()
    {
        await CheckReplay("| 1 ", Result(("x", Decimal(1, 28))));
    }

    [Fact]
    public async Task ReplayDecimal38()
    {
        await CheckReplay("| 1 ", Result(("x", Decimal(1, 38))));
    }

    [Fact]
    public async Task ReplayOffset()
    {
        await CheckReplay("05:30:00 +05:30", Result(("x", LocalTime())));
    }

    [Fact]
    public async Task ReplayCodePage()
    {
        await CheckReplay("é", Result(("x", Varchar1252("é"))));
    }

    [Fact]
    public async Task ReplayAmbiguousDone()
    {
        await CheckReplay("ambiguous DONE", Legacy());
    }

    private static async Task CheckReplay(string expected, params byte[][] chunks)
    {
        var path = Path.GetTempFileName();
        using var result = new StringWriter();
        var saved = Console.Out;
        try
        {
            Console.SetOut(result);
            using (var file = File.Create(path))
            {
                foreach (var chunk in chunks)
                {
                    var header = new byte[13];
                    header[8] = 1; // Server response
                    BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(9), chunk.Length);
                    file.Write(header);
                    file.Write(chunk);
                }
            }
            await DumpReader.ReadDumpAsync(path, true, false);
        }
        finally
        {
            Console.SetOut(saved);
            File.Delete(path);
        }
        Assert.Contains(expected, result.ToString());
    }

    [Fact]
    public void MoneyParameter()
    {
        CheckParameter(Money(12.3456m), "12.3456");
    }

    [Fact]
    public void SmallMoneyParameter()
    {
        CheckParameter(SmallMoney(12.3456m), "12.3456");
    }

    [Fact]
    public void NullableMoneyParameter()
    {
        CheckParameter(Money(12.3456m, nullable: true), "12.3456");
    }

    [Fact]
    public void ScaledDecimalParameter()
    {
        CheckParameter(Decimal(100, 9, 4), "0.0100");
    }

    [Fact]
    public void VarcharParameter()
    {
        CheckParameter(Varchar1252("é"), "'é'");
    }

    [Fact]
    public void SplitUtf8Parameter()
    {
        CheckParameter(Utf8Max("é", chunkSize: 1), "'é'");
    }

    private static void CheckParameter(SqlValue value, string expected)
    {
        var request = Decode(Rpc(value));
        Assert.Contains(request.Details, d => d.EndsWith("= " + expected));
        Assert.Contains(request.Details, d => d.Contains("@i int = 42"));
        var result = Decode(new TdsMessageBuilder().ReturnValue(value).Done(0).Build());
        Assert.Contains(result.Details, d => d.Contains(expected));
        Assert.Equal(0UL, result.Tokens.Last().Count);
    }

    [Fact]
    public void NbcRowCrossesBitmapBoundary()
    {
        var values = Enumerable.Repeat(Int(null), 8).Append(Int(42)).ToArray();
        var packet = Decode(new TdsMessageBuilder().Metadata(values.Select((v, i) => ($"c{i}", v)).ToArray())
            .NbcRow(values).Done(0).Build());
        var row = packet.Tokens[1];
        Assert.All(row.Values!.Take(8), Assert.Null);
        Assert.Equal("42", row.Values![8]);
        Assert.Equal(8, row.Length);
        Assert.Equal(0UL, packet.Tokens[2].Count);
    }
}
