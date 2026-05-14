using System.Buffers.Binary;
using System.Net;
using TDSAnalyzer.Tds;

namespace TDSAnalyzer.Proxy;

/// <summary>
/// Reads Wireshark capture files (.pcap and .pcapng), reassembles TCP streams,
/// and feeds TDS payloads through the existing token parsing pipeline.
///
/// Supported link-layer types: Ethernet (1), raw IPv4 (101/228), raw IPv6 (229),
/// Linux SLL (113), Linux SLL2 (276), NULL/BSD loopback (0).
/// </summary>
public static class PcapReader
{
    // libpcap magic numbers
    private const uint PcapMagicMicro = 0xA1B2C3D4; // microsecond, big-endian-on-disk
    private const uint PcapMagicMicroSwap = 0xD4C3B2A1; // microsecond, little-endian-on-disk
    private const uint PcapMagicNano = 0xA1B23C4D; // nanosecond, big-endian-on-disk
    private const uint PcapMagicNanoSwap = 0x4D3CB2A1; // nanosecond, little-endian-on-disk

    // pcapng block types
    private const uint BlockSectionHeader = 0x0A0D0D0A;
    private const uint BlockInterfaceDescription = 0x00000001;
    private const uint BlockEnhancedPacket = 0x00000006;
    private const uint BlockSimplePacket = 0x00000003;
    private const uint BlockPacket = 0x00000002; // deprecated, still seen

    private const uint PcapNgByteOrderMagic = 0x1A2B3C4D;

    // Link types
    private const int LinkTypeNull = 0;
    private const int LinkTypeEthernet = 1;
    private const int LinkTypeRaw = 101;
    private const int LinkTypeLinuxSll = 113;
    private const int LinkTypeRawIPv4 = 228;
    private const int LinkTypeRawIPv6 = 229;
    private const int LinkTypeLinuxSll2 = 276;

    public static async Task ReadPcapAsync(string filePath, bool verbose, bool hexDump, int sqlPort, string? logBasePath = null)
    {
        if (!File.Exists(filePath))
        {
            Console.Error.WriteLine($"File not found: {filePath}");
            return;
        }

        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);

        // Peek magic
        byte[] magicBuf = new byte[4];
        if (await ReadExactAsync(fs, magicBuf, 0, 4) < 4)
        {
            Console.Error.WriteLine("File too small to be a pcap/pcapng capture.");
            return;
        }
        fs.Position = 0;

        uint magic = BinaryPrimitives.ReadUInt32BigEndian(magicBuf);
        if (magic == BlockSectionHeader)
        {
            await ReadPcapNgAsync(fs, verbose, hexDump, sqlPort, filePath, logBasePath);
        }
        else
        {
            uint magicLe = BinaryPrimitives.ReadUInt32LittleEndian(magicBuf);
            if (magicLe == PcapMagicMicro || magicLe == PcapMagicMicroSwap
                || magicLe == PcapMagicNano || magicLe == PcapMagicNanoSwap)
            {
                await ReadPcapClassicAsync(fs, verbose, hexDump, sqlPort, filePath, logBasePath);
            }
            else
            {
                Console.Error.WriteLine($"Unrecognized capture file format. Magic: 0x{magicLe:X8}");
            }
        }
    }

    // ─── Classic libpcap ───────────────────────────────────────────────────

    private static async Task ReadPcapClassicAsync(FileStream fs, bool verbose, bool hexDump, int sqlPort, string filePath, string? logBasePath)
    {
        byte[] hdr = new byte[24];
        if (await ReadExactAsync(fs, hdr, 0, 24) < 24)
        {
            Console.Error.WriteLine("Truncated pcap global header.");
            return;
        }

        uint rawMagic = BinaryPrimitives.ReadUInt32LittleEndian(hdr);
        bool swap = rawMagic == PcapMagicMicroSwap || rawMagic == PcapMagicNanoSwap;
        // If swap is true, on-disk bytes are big-endian; we still read LE then swap.
        // Simpler: detect endianness by which orientation gives a known magic.
        bool nano;
        bool littleEndian;
        if (rawMagic == PcapMagicMicro) { littleEndian = true; nano = false; }
        else if (rawMagic == PcapMagicNano) { littleEndian = true; nano = true; }
        else if (rawMagic == PcapMagicMicroSwap) { littleEndian = false; nano = false; }
        else if (rawMagic == PcapMagicNanoSwap) { littleEndian = false; nano = true; }
        else
        {
            Console.Error.WriteLine($"Unknown pcap magic 0x{rawMagic:X8}");
            return;
        }
        _ = swap;

        int linkType = (int)ReadUInt32(hdr, 20, littleEndian);

        using var processor = new TdsFlowProcessor(sqlPort, verbose, hexDump, logBasePath);
        int packetNumber = 0;
        byte[] recHdr = new byte[16];

        while (true)
        {
            int read = await ReadExactAsync(fs, recHdr, 0, 16);
            if (read == 0) break;
            if (read < 16) break;

            uint tsSec = ReadUInt32(recHdr, 0, littleEndian);
            uint tsFrac = ReadUInt32(recHdr, 4, littleEndian);
            uint inclLen = ReadUInt32(recHdr, 8, littleEndian);
            // uint origLen = ReadUInt32(recHdr, 12, littleEndian);

            if (inclLen == 0) continue;
            if (inclLen > 65535 * 4) // sanity cap
            {
                Console.Error.WriteLine($"Suspicious packet length {inclLen}, aborting.");
                return;
            }

            byte[] data = new byte[inclLen];
            if (await ReadExactAsync(fs, data, 0, (int)inclLen) < (int)inclLen) break;
            packetNumber++;

            long tsMillis = nano
                ? (long)tsSec * 1000 + tsFrac / 1_000_000
                : (long)tsSec * 1000 + tsFrac / 1_000;

            ProcessFrame(data, 0, (int)inclLen, linkType, tsMillis, packetNumber, processor);
        }

        processor.Flush();
        Console.WriteLine($"\n[INFO] Processed {packetNumber} packets from {filePath}");
        processor.PrintSummary();
    }

    // ─── pcapng ────────────────────────────────────────────────────────────

    private sealed class PcapNgInterface
    {
        public int LinkType { get; set; }
        public byte TsResol { get; set; } = 6; // default: microseconds
        public long TsOffset { get; set; } = 0;
    }

    private static async Task ReadPcapNgAsync(FileStream fs, bool verbose, bool hexDump, int sqlPort, string filePath, string? logBasePath)
    {
        using var processor = new TdsFlowProcessor(sqlPort, verbose, hexDump, logBasePath);
        var interfaces = new List<PcapNgInterface>();
        bool littleEndian = true; // determined per section
        int packetNumber = 0;

        byte[] blockHeader = new byte[8];

        while (true)
        {
            int read = await ReadExactAsync(fs, blockHeader, 0, 8);
            if (read == 0) break;
            if (read < 8) break;

            // For all blocks except SHB, byte order is the section's order.
            // SHB starts every section and declares the byte order via the BOM.
            uint blockType = ReadUInt32(blockHeader, 0, littleEndian);
            uint blockTotalLen = ReadUInt32(blockHeader, 4, littleEndian);

            // SHB detection: BlockType in section is always read with section order;
            // however, BlockType bytes for SHB are 0x0A 0x0D 0x0D 0x0A which is identical
            // either endianness, so we can detect it before knowing endianness.
            byte[] body;
            if (blockType == BlockSectionHeader || (blockHeader[0] == 0x0A && blockHeader[1] == 0x0D && blockHeader[2] == 0x0D && blockHeader[3] == 0x0A))
            {
                // Read the rest of SHB to find byte-order magic
                // Re-read total length using either endian; first need 4 bytes of BOM
                // Read entire block now: re-read total length once we know endianness.
                // We have first 8 bytes already. Read next 4 (BOM).
                byte[] bom = new byte[4];
                if (await ReadExactAsync(fs, bom, 0, 4) < 4) break;
                uint bomBe = BinaryPrimitives.ReadUInt32BigEndian(bom);
                uint bomLe = BinaryPrimitives.ReadUInt32LittleEndian(bom);
                if (bomLe == PcapNgByteOrderMagic) littleEndian = true;
                else if (bomBe == PcapNgByteOrderMagic) littleEndian = false;
                else
                {
                    Console.Error.WriteLine($"Invalid pcapng byte-order magic 0x{bomLe:X8}.");
                    return;
                }
                // Re-interpret total length with correct endianness
                blockTotalLen = ReadUInt32(blockHeader, 4, littleEndian);
                if (blockTotalLen < 16 || blockTotalLen > int.MaxValue) break;

                int remaining = (int)blockTotalLen - 12; // already consumed 8 (hdr) + 4 (BOM)
                body = new byte[remaining];
                if (await ReadExactAsync(fs, body, 0, remaining) < remaining) break;
                // New section: interfaces reset
                interfaces.Clear();
                continue;
            }

            if (blockTotalLen < 12 || blockTotalLen > int.MaxValue) break;
            int bodyLen = (int)blockTotalLen - 12; // hdr 8 + trailing 4
            body = new byte[bodyLen];
            if (await ReadExactAsync(fs, body, 0, bodyLen) < bodyLen) break;
            // skip trailing total length
            byte[] trailer = new byte[4];
            if (await ReadExactAsync(fs, trailer, 0, 4) < 4) break;

            switch (blockType)
            {
                case BlockInterfaceDescription:
                {
                    if (bodyLen < 8) break;
                    int linkType = ReadUInt16(body, 0, littleEndian);
                    // skip reserved (2) + snaplen (4)
                    var iface = new PcapNgInterface { LinkType = linkType };
                    ParsePcapNgOptions(body, 8, bodyLen - 8, littleEndian, iface);
                    interfaces.Add(iface);
                    break;
                }
                case BlockEnhancedPacket:
                {
                    if (bodyLen < 20) break;
                    int ifaceId = (int)ReadUInt32(body, 0, littleEndian);
                    uint tsHigh = ReadUInt32(body, 4, littleEndian);
                    uint tsLow = ReadUInt32(body, 8, littleEndian);
                    uint capturedLen = ReadUInt32(body, 12, littleEndian);
                    // uint packetLen = ReadUInt32(body, 16, littleEndian);
                    if (capturedLen > bodyLen - 20) break;
                    if (ifaceId < 0 || ifaceId >= interfaces.Count) break;
                    var iface = interfaces[ifaceId];
                    long ts = ((long)tsHigh << 32) | tsLow;
                    long tsMillis = ConvertTimestampToMillis(ts, iface.TsResol, iface.TsOffset);

                    packetNumber++;
                    ProcessFrame(body, 20, (int)capturedLen, iface.LinkType, tsMillis, packetNumber, processor);
                    break;
                }
                case BlockSimplePacket:
                {
                    if (bodyLen < 4) break;
                    uint capturedLen = ReadUInt32(body, 0, littleEndian);
                    if (capturedLen > bodyLen - 4) break;
                    // Simple packet has no timestamp and no interface id; assume iface 0
                    int linkType = interfaces.Count > 0 ? interfaces[0].LinkType : LinkTypeEthernet;
                    packetNumber++;
                    ProcessFrame(body, 4, (int)capturedLen, linkType, 0, packetNumber, processor);
                    break;
                }
                case BlockPacket:
                {
                    if (bodyLen < 20) break;
                    int ifaceId = ReadUInt16(body, 0, littleEndian);
                    // drop count (2), tsHigh (4), tsLow (4), capLen (4), pktLen (4)
                    uint tsHigh = ReadUInt32(body, 4, littleEndian);
                    uint tsLow = ReadUInt32(body, 8, littleEndian);
                    uint capturedLen = ReadUInt32(body, 12, littleEndian);
                    if (capturedLen > bodyLen - 20) break;
                    if (ifaceId < 0 || ifaceId >= interfaces.Count) break;
                    var iface = interfaces[ifaceId];
                    long ts = ((long)tsHigh << 32) | tsLow;
                    long tsMillis = ConvertTimestampToMillis(ts, iface.TsResol, iface.TsOffset);
                    packetNumber++;
                    ProcessFrame(body, 20, (int)capturedLen, iface.LinkType, tsMillis, packetNumber, processor);
                    break;
                }
                default:
                    // Unknown / uninteresting block — skip
                    break;
            }
        }

        processor.Flush();
        Console.WriteLine($"\n[INFO] Processed {packetNumber} packets from {filePath}");
        processor.PrintSummary();
    }

    private static void ParsePcapNgOptions(byte[] data, int offset, int length, bool littleEndian, PcapNgInterface iface)
    {
        int pos = offset;
        int end = offset + length;
        while (pos + 4 <= end)
        {
            int code = ReadUInt16(data, pos, littleEndian);
            int len = ReadUInt16(data, pos + 2, littleEndian);
            pos += 4;
            if (code == 0) break; // opt_endofopt
            if (pos + len > end) break;
            if (code == 9 && len >= 1) // if_tsresol
            {
                iface.TsResol = data[pos];
            }
            else if (code == 14 && len >= 8) // if_tsoffset
            {
                iface.TsOffset = (long)ReadUInt64(data, pos, littleEndian);
            }
            // pad to 4 bytes
            int padded = (len + 3) & ~3;
            pos += padded;
        }
    }

    private static long ConvertTimestampToMillis(long ts, byte tsResol, long tsOffset)
    {
        // tsResol: high bit = base 2; low 7 bits = exponent.
        // Most captures use 6 (microseconds). We convert raw ts → milliseconds.
        bool base2 = (tsResol & 0x80) != 0;
        int exponent = tsResol & 0x7F;
        long tsMillis;
        if (!base2)
        {
            // ts is in 10^-exponent seconds
            if (exponent == 3) tsMillis = ts; // already ms
            else if (exponent == 6) tsMillis = ts / 1_000;
            else if (exponent == 9) tsMillis = ts / 1_000_000;
            else if (exponent == 0) tsMillis = ts * 1_000;
            else
            {
                // generic
                double scale = Math.Pow(10, exponent - 3);
                tsMillis = (long)(ts / scale);
            }
        }
        else
        {
            // 2^-exponent seconds per unit
            double seconds = ts / Math.Pow(2, exponent);
            tsMillis = (long)(seconds * 1000);
        }
        return tsMillis + tsOffset * 1000;
    }

    // ─── Frame decoding (link → IP → TCP) ──────────────────────────────────

    private static void ProcessFrame(byte[] data, int offset, int length, int linkType,
                                     long tsMillis, int packetNumber, TdsFlowProcessor processor)
    {
        int pos = offset;
        int end = offset + length;

        // Strip link-layer header → expose IP payload
        switch (linkType)
        {
            case LinkTypeEthernet:
            {
                if (pos + 14 > end) return;
                int etherType = (data[pos + 12] << 8) | data[pos + 13];
                pos += 14;
                // Strip VLAN tag(s)
                while (etherType == 0x8100 || etherType == 0x88A8)
                {
                    if (pos + 4 > end) return;
                    etherType = (data[pos + 2] << 8) | data[pos + 3];
                    pos += 4;
                }
                if (etherType == 0x0800) ProcessIPv4(data, pos, end, tsMillis, packetNumber, processor);
                else if (etherType == 0x86DD) ProcessIPv6(data, pos, end, tsMillis, packetNumber, processor);
                break;
            }
            case LinkTypeNull:
            {
                // BSD loopback: 4-byte protocol family (host byte order); 2 = IPv4, 24/28/30 = IPv6
                if (pos + 4 > end) return;
                uint family = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(pos));
                pos += 4;
                if (family == 2) ProcessIPv4(data, pos, end, tsMillis, packetNumber, processor);
                else if (family == 24 || family == 28 || family == 30) ProcessIPv6(data, pos, end, tsMillis, packetNumber, processor);
                break;
            }
            case LinkTypeRaw:
            {
                if (pos >= end) return;
                int version = (data[pos] >> 4) & 0x0F;
                if (version == 4) ProcessIPv4(data, pos, end, tsMillis, packetNumber, processor);
                else if (version == 6) ProcessIPv6(data, pos, end, tsMillis, packetNumber, processor);
                break;
            }
            case LinkTypeRawIPv4:
                ProcessIPv4(data, pos, end, tsMillis, packetNumber, processor);
                break;
            case LinkTypeRawIPv6:
                ProcessIPv6(data, pos, end, tsMillis, packetNumber, processor);
                break;
            case LinkTypeLinuxSll:
            {
                if (pos + 16 > end) return;
                int protocol = (data[pos + 14] << 8) | data[pos + 15];
                pos += 16;
                if (protocol == 0x0800) ProcessIPv4(data, pos, end, tsMillis, packetNumber, processor);
                else if (protocol == 0x86DD) ProcessIPv6(data, pos, end, tsMillis, packetNumber, processor);
                break;
            }
            case LinkTypeLinuxSll2:
            {
                if (pos + 20 > end) return;
                int protocol = (data[pos] << 8) | data[pos + 1];
                pos += 20;
                if (protocol == 0x0800) ProcessIPv4(data, pos, end, tsMillis, packetNumber, processor);
                else if (protocol == 0x86DD) ProcessIPv6(data, pos, end, tsMillis, packetNumber, processor);
                break;
            }
            default:
                // Unsupported link type — skip
                break;
        }
    }

    private static void ProcessIPv4(byte[] data, int offset, int end, long tsMillis, int packetNumber, TdsFlowProcessor processor)
    {
        if (offset + 20 > end) return;
        byte versionIhl = data[offset];
        if ((versionIhl >> 4) != 4) return;
        int ihl = (versionIhl & 0x0F) * 4;
        if (ihl < 20 || offset + ihl > end) return;
        int totalLen = (data[offset + 2] << 8) | data[offset + 3];
        byte protocol = data[offset + 9];
        if (protocol != 6) return; // not TCP

        var srcIp = new IPAddress(new[] { data[offset + 12], data[offset + 13], data[offset + 14], data[offset + 15] });
        var dstIp = new IPAddress(new[] { data[offset + 16], data[offset + 17], data[offset + 18], data[offset + 19] });

        int tcpStart = offset + ihl;
        int ipPayloadEnd = Math.Min(offset + totalLen, end);
        if (ipPayloadEnd <= tcpStart) return;
        ProcessTcp(data, tcpStart, ipPayloadEnd, srcIp, dstIp, tsMillis, packetNumber, processor);
    }

    private static void ProcessIPv6(byte[] data, int offset, int end, long tsMillis, int packetNumber, TdsFlowProcessor processor)
    {
        if (offset + 40 > end) return;
        byte versionTc = data[offset];
        if ((versionTc >> 4) != 6) return;
        int payloadLen = (data[offset + 4] << 8) | data[offset + 5];
        byte nextHeader = data[offset + 6];

        var srcBytes = new byte[16];
        Array.Copy(data, offset + 8, srcBytes, 0, 16);
        var dstBytes = new byte[16];
        Array.Copy(data, offset + 24, dstBytes, 0, 16);
        var srcIp = new IPAddress(srcBytes);
        var dstIp = new IPAddress(dstBytes);

        int pos = offset + 40;
        int payloadEnd = Math.Min(offset + 40 + payloadLen, end);

        // Walk extension headers
        while (nextHeader == 0 || nextHeader == 43 || nextHeader == 44 || nextHeader == 60)
        {
            if (pos + 8 > payloadEnd) return;
            byte nh = data[pos];
            int hdrLen = (data[pos + 1] + 1) * 8;
            pos += hdrLen;
            nextHeader = nh;
        }
        if (nextHeader != 6) return; // not TCP
        if (pos >= payloadEnd) return;
        ProcessTcp(data, pos, payloadEnd, srcIp, dstIp, tsMillis, packetNumber, processor);
    }

    private static void ProcessTcp(byte[] data, int offset, int end, IPAddress srcIp, IPAddress dstIp,
                                   long tsMillis, int packetNumber, TdsFlowProcessor processor)
    {
        if (offset + 20 > end) return;
        int srcPort = (data[offset] << 8) | data[offset + 1];
        int dstPort = (data[offset + 2] << 8) | data[offset + 3];
        uint seq = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset + 4));
        // uint ack = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(offset + 8));
        byte dataOffsetByte = data[offset + 12];
        int dataOffsetBytes = ((dataOffsetByte >> 4) & 0x0F) * 4;
        if (dataOffsetBytes < 20 || offset + dataOffsetBytes > end) return;
        byte flags = data[offset + 13];
        bool syn = (flags & 0x02) != 0;
        bool fin = (flags & 0x01) != 0;
        bool rst = (flags & 0x04) != 0;

        int payloadOffset = offset + dataOffsetBytes;
        int payloadLen = end - payloadOffset;
        if (payloadLen < 0) payloadLen = 0;

        processor.ProcessTcpSegment(srcIp, srcPort, dstIp, dstPort, seq, syn, fin, rst,
                                    data, payloadOffset, payloadLen, tsMillis, packetNumber);
    }

    // ─── Helpers ────────────────────────────────────────────────────────────

    private static uint ReadUInt32(byte[] buf, int offset, bool littleEndian) =>
        littleEndian
            ? BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(offset))
            : BinaryPrimitives.ReadUInt32BigEndian(buf.AsSpan(offset));

    private static ulong ReadUInt64(byte[] buf, int offset, bool littleEndian) =>
        littleEndian
            ? BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(offset))
            : BinaryPrimitives.ReadUInt64BigEndian(buf.AsSpan(offset));

    private static int ReadUInt16(byte[] buf, int offset, bool littleEndian) =>
        littleEndian
            ? BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(offset))
            : BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(offset));

    private static async Task<int> ReadExactAsync(FileStream stream, byte[] buffer, int offset, int count)
    {
        int totalRead = 0;
        while (totalRead < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset + totalRead, count - totalRead));
            if (read == 0) break;
            totalRead += read;
        }
        return totalRead;
    }
}

/// <summary>
/// Per-flow TCP reassembly + TDS framing. Maintains state for each direction
/// of each TCP flow observed in the capture.
/// </summary>
internal sealed class TdsFlowProcessor : IDisposable
{
    private readonly int _sqlPort;
    private readonly bool _verbose;
    private readonly bool _hexDump;
    private readonly string? _logBasePath;
    private readonly Dictionary<string, FlowState> _flows = new();
    private int _flowCounter;

    public TdsFlowProcessor(int sqlPort, bool verbose, bool hexDump, string? logBasePath = null)
    {
        _sqlPort = sqlPort;
        _verbose = verbose;
        _hexDump = hexDump;
        _logBasePath = logBasePath;
    }

    public void Dispose()
    {
        foreach (var f in _flows.Values)
        {
            f.PerConnWriter?.Dispose();
            f.PerConnWriter = null;
        }
    }

    public void ProcessTcpSegment(IPAddress srcIp, int srcPort, IPAddress dstIp, int dstPort,
                                  uint seq, bool syn, bool fin, bool rst,
                                  byte[] data, int payloadOffset, int payloadLen,
                                  long tsMillis, int packetNumber)
    {
        // Only flows that involve the SQL server port matter.
        if (srcPort != _sqlPort && dstPort != _sqlPort)
            return;

        string flowKey = BuildFlowKey(srcIp, srcPort, dstIp, dstPort);
        if (!_flows.TryGetValue(flowKey, out var flow))
        {
            // Allocate FlowState lazily but do NOT assign a Conn# or print the
            // "New connection" line yet — lots of TCP flows on port 1433 are
            // SqlClient parallel-IP race losers (SYN/ACK then immediate RST,
            // no TDS payload). We only announce a flow once it carries at
            // least one valid TDS packet, so the visible Conn# numbering
            // tracks logical SSMS sessions instead of raw TCP attempts.
            flow = new FlowState
            {
                ClientEndpoint = (srcPort == _sqlPort) ? $"{dstIp}:{dstPort}" : $"{srcIp}:{srcPort}",
                ServerEndpoint = (srcPort == _sqlPort) ? $"{srcIp}:{srcPort}" : $"{dstIp}:{dstPort}"
            };
            _flows[flowKey] = flow;
        }

        bool clientToServer = (dstPort == _sqlPort);
        var half = clientToServer ? flow.C2S : flow.S2C;

        // RST → flow done
        if (rst)
        {
            return;
        }

        if (syn)
        {
            // Initialise next expected seq to ISN+1 (SYN consumes one seq)
            half.NextSeq = unchecked(seq + 1);
            half.Initialised = true;
            return;
        }

        if (payloadLen == 0)
        {
            if (fin)
            {
                // Try to flush any pending out-of-order (likely nothing useful)
            }
            return;
        }

        if (!half.Initialised)
        {
            half.NextSeq = seq;
            half.Initialised = true;
        }

        // Compare seq vs nextSeq using mod-2^32 wrap semantics
        int diff = unchecked((int)(seq - half.NextSeq));
        if (diff == 0)
        {
            DeliverPayload(flow, clientToServer, data, payloadOffset, payloadLen, tsMillis, packetNumber);
            half.NextSeq = unchecked(half.NextSeq + (uint)payloadLen);
            DrainPending(flow, clientToServer, tsMillis, packetNumber);
        }
        else if (diff < 0)
        {
            // Retransmission or overlap from before
            int overlap = -diff; // how many bytes are already past
            if (overlap < payloadLen)
            {
                int newOffset = payloadOffset + overlap;
                int newLen = payloadLen - overlap;
                DeliverPayload(flow, clientToServer, data, newOffset, newLen, tsMillis, packetNumber);
                half.NextSeq = unchecked(half.NextSeq + (uint)newLen);
                DrainPending(flow, clientToServer, tsMillis, packetNumber);
            }
            // else: pure retransmission, ignore
        }
        else
        {
            // Out of order — buffer it
            byte[] copy = new byte[payloadLen];
            Buffer.BlockCopy(data, payloadOffset, copy, 0, payloadLen);
            half.Pending[seq] = copy;

            // Safety cap: don't let pending grow unbounded
            if (half.Pending.Count > 1024)
            {
                half.Pending.Clear();
            }
        }
    }

    private void DrainPending(FlowState flow, bool clientToServer, long tsMillis, int packetNumber)
    {
        var half = clientToServer ? flow.C2S : flow.S2C;
        bool progressed = true;
        while (progressed)
        {
            progressed = false;
            if (half.Pending.Count == 0) break;
            // Find the segment matching NextSeq, or any segment whose range covers NextSeq
            if (half.Pending.TryGetValue(half.NextSeq, out var payload))
            {
                half.Pending.Remove(half.NextSeq);
                DeliverPayload(flow, clientToServer, payload, 0, payload.Length, tsMillis, packetNumber);
                half.NextSeq = unchecked(half.NextSeq + (uint)payload.Length);
                progressed = true;
                continue;
            }
            // Check for overlapping segments
            foreach (var kvp in half.Pending)
            {
                int d = unchecked((int)(kvp.Key - half.NextSeq));
                if (d < 0 && -d < kvp.Value.Length)
                {
                    int overlap = -d;
                    int len = kvp.Value.Length - overlap;
                    DeliverPayload(flow, clientToServer, kvp.Value, overlap, len, tsMillis, packetNumber);
                    half.NextSeq = unchecked(half.NextSeq + (uint)len);
                    half.Pending.Remove(kvp.Key);
                    progressed = true;
                    break;
                }
            }
        }
    }

    private void DeliverPayload(FlowState flow, bool clientToServer, byte[] data, int offset, int length,
                                long tsMillis, int packetNumber)
    {
        var half = clientToServer ? flow.C2S : flow.S2C;
        var assembler = clientToServer ? flow.C2SAssembler : flow.S2CAssembler;
        string direction = clientToServer ? "CLIENT --> SERVER" : "SERVER --> CLIENT";
        var dt = tsMillis > 0
            ? DateTimeOffset.FromUnixTimeMilliseconds(tsMillis).LocalDateTime
            : DateTime.MinValue;
        string tsPrefix = tsMillis > 0 ? $"[{dt:HH:mm:ss.fff}] " : "";

        // Append to TDS byte buffer
        half.TdsBuffer.Write(data, offset, length);
        byte[] buf = half.TdsBuffer.GetBuffer();
        int bufLen = (int)half.TdsBuffer.Length;
        int pos = 0;

        while (pos + TdsPacketHeader.HeaderSize <= bufLen)
        {
            var header = TdsPacketHeader.TryParse(buf.AsSpan(pos, TdsPacketHeader.HeaderSize));
            if (header is null) break;
            byte typeByte = buf[pos];
            if (typeByte < 0x01 || typeByte > 0x12 || header.Length < TdsPacketHeader.HeaderSize || header.Length > 65535)
            {
                // Likely TLS-wrapped traffic or out-of-sync. Skip remaining buffered bytes.
                // Only surface this if the flow has already been announced — otherwise
                // it's noise from a flow that never carried a valid TDS packet (e.g.
                // a SqlClient parallel-IP race loser with stray bytes, or a mid-stream
                // capture starting partway through TLS).
                if (flow.Announced)
                {
                    if (typeByte == 0x14 || typeByte == 0x15 || typeByte == 0x16 || typeByte == 0x17)
                    {
                        WriteFlowLine(flow, $"{tsPrefix}[Conn#{flow.Id:D3}] {direction} | TLS record (type 0x{typeByte:X2}, {bufLen - pos} bytes buffered) — encrypted, cannot decode");
                    }
                    else
                    {
                        WriteFlowLine(flow, $"{tsPrefix}[Conn#{flow.Id:D3}] {direction} | Non-TDS payload (first byte 0x{typeByte:X2}, {bufLen - pos} bytes) — discarding");
                    }
                }
                pos = bufLen;
                break;
            }

            if (pos + header.Length > bufLen)
                break; // wait for more bytes

            // First valid TDS packet for this flow: assign Conn# and announce.
            if (!flow.Announced)
            {
                flow.Id = ++_flowCounter;
                flow.Announced = true;
                if (_logBasePath is not null)
                {
                    string perConnPath = GetPerConnectionPath(_logBasePath, flow.Id, ".txt");
                    flow.PerConnWriter = new StreamWriter(perConnPath, append: false, encoding: System.Text.Encoding.UTF8) { AutoFlush = true };
                }
                WriteFlowLine(flow, $"{tsPrefix}[INFO] New connection #{flow.Id:D3}: {flow.ClientEndpoint} ⇄ {flow.ServerEndpoint}");
            }

            WriteFlowLine(flow, $"{tsPrefix}[Conn#{flow.Id:D3}] {direction} | {header}");

            int payloadLen = header.Length - TdsPacketHeader.HeaderSize;
            if (payloadLen > 0)
            {
                foreach (string line in assembler.ProcessPacket(header, buf, pos + TdsPacketHeader.HeaderSize, payloadLen))
                    WriteFlowLine(flow, line);

                if (_hexDump)
                {
                    WriteFlowLine(flow, "  Hex dump:");
                    WriteHexDump(buf, pos + TdsPacketHeader.HeaderSize, payloadLen, line => WriteFlowLine(flow, line));
                }
            }

            pos += header.Length;
        }

        // Compact buffer: keep only unread tail
        if (pos > 0)
        {
            int remaining = bufLen - pos;
            if (remaining > 0)
            {
                var tail = new byte[remaining];
                Buffer.BlockCopy(buf, pos, tail, 0, remaining);
                half.TdsBuffer.SetLength(0);
                half.TdsBuffer.Write(tail, 0, remaining);
            }
            else
            {
                half.TdsBuffer.SetLength(0);
            }
        }

        // Suppress unused warnings
        _ = packetNumber;
        _ = _verbose;
    }

    public void Flush()
    {
        // Nothing to do — incomplete TDS messages are simply not emitted.
    }

    public void PrintSummary()
    {
        int announced = 0;
        int suppressed = 0;
        foreach (var f in _flows.Values)
        {
            if (f.Announced) announced++;
            else suppressed++;
        }

        Console.WriteLine($"[INFO] {announced} TDS connection(s) seen on port {_sqlPort}");
        if (suppressed > 0)
        {
            Console.WriteLine($"[INFO] {suppressed} additional TCP flow(s) suppressed (no valid TDS payload — likely SqlClient parallel-IP race losers or unrelated TCP traffic)");
        }
        foreach (var f in _flows.Values)
        {
            if (!f.Announced) continue;
            Console.WriteLine($"  Conn#{f.Id:D3}: {f.ClientEndpoint} ⇄ {f.ServerEndpoint}");
        }
    }

    private static string BuildFlowKey(IPAddress srcIp, int srcPort, IPAddress dstIp, int dstPort)
    {
        string a = $"{srcIp}:{srcPort}";
        string b = $"{dstIp}:{dstPort}";
        return string.CompareOrdinal(a, b) < 0 ? $"{a}|{b}" : $"{b}|{a}";
    }

    private void WriteFlowLine(FlowState flow, string line)
    {
        Console.WriteLine(line);
        flow.PerConnWriter?.WriteLine(line);
    }

    /// <summary>
    /// Mirrors `TcpProxy.GetPerConnectionPath`: turns a base log path like
    /// `out.txt` into per-connection paths `out_001.txt`, `out_002.txt`, …
    /// </summary>
    private static string GetPerConnectionPath(string basePath, int connId, string defaultExtension)
    {
        string dir = Path.GetDirectoryName(basePath) ?? ".";
        string name = Path.GetFileNameWithoutExtension(basePath);
        string ext = Path.GetExtension(basePath);
        if (string.IsNullOrEmpty(ext))
            ext = defaultExtension;
        return Path.Combine(dir, $"{name}_{connId:D3}{ext}");
    }

    private static void WriteHexDump(byte[] data, int offset, int length, Action<string> write)
    {
        const int bytesPerLine = 16;
        for (int i = 0; i < length; i += bytesPerLine)
        {
            int lineLen = Math.Min(bytesPerLine, length - i);
            string hex = string.Join(" ", data.Skip(offset + i).Take(lineLen).Select(b => $"{b:X2}"));
            string ascii = new string(data.Skip(offset + i).Take(lineLen).Select(b => b >= 32 && b < 127 ? (char)b : '.').ToArray());
            write($"    {i:X4}  {hex,-47}  {ascii}");
        }
    }

    private sealed class FlowState
    {
        public int Id { get; set; }
        public bool Announced { get; set; }
        public string ClientEndpoint { get; init; } = "";
        public string ServerEndpoint { get; init; } = "";
        public StreamWriter? PerConnWriter { get; set; }
        public HalfStream C2S { get; } = new();
        public HalfStream S2C { get; } = new();
        public TdsMessageAssembler C2SAssembler { get; } = new();
        public TdsMessageAssembler S2CAssembler { get; } = new();
    }

    private sealed class HalfStream
    {
        public uint NextSeq;
        public bool Initialised;
        public readonly SortedDictionary<uint, byte[]> Pending = new();
        public readonly MemoryStream TdsBuffer = new();
    }
}
