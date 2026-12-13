using System.Buffers.Binary;

namespace TDSAnalyzer.Tds;

public sealed class TdsSession
{
    public uint Version { get; set; }
    public bool Legacy => (Version >> 24) is 0x70 or 0x71;
    public int ClassificationVersion { get; set; }
    public bool? HasCek { get; set; }
    internal int DetailCount { get; set; }
    internal Action<TokenSpan>? Observe { get; set; }
}

public record TokenSpan(byte Type, int Offset, int Length, string?[]? Values = null, ulong? Count = null,
    List<ColumnInfo>? Columns = null, int DetailIndex = 0);
public record TracePacket(TdsPacketHeader? Header, byte[] Payload, ushort? Sid,
    IReadOnlyList<string> Details, IReadOnlyList<TokenSpan> Tokens, string? Diagnostic = null);

/// <summary>One instance per direction. SMP payloads have independent TDS streams.</summary>
public sealed class TraceDecoder
{
    private readonly MemoryStream _tail = new();
    private readonly Dictionary<ushort, TraceDecoder> _channels = new();
    private readonly TdsMessageAssembler _assembler = new();
    private readonly TdsSession _session;
    private readonly ushort? _sid;

    public TraceDecoder(TdsSession? session = null, ushort? sid = null)
    {
        _session = session ?? new();
        _sid = sid;
    }

    private TracePacket Notice(string text, ushort? sid = null) =>
        new(null, [], sid ?? _sid, [], [], text);

    public IEnumerable<TracePacket> Finish()
    {
        if (_tail.Length > 0) yield return Notice($"[truncated frame: {_tail.Length} buffered bytes]");
        if (_assembler.Pending) yield return Notice("[missing EOM]");
        foreach (var stream in _channels.Values)
            foreach (var item in stream.Finish()) yield return item;
    }

    public List<TracePacket> Feed(byte[] bytes, int offset, int count)
    {
        var events = new List<TracePacket>();
        _tail.Write(bytes, offset, count);
        byte[] data = _tail.GetBuffer();
        int pos = 0, end = (int)_tail.Length;
        while (pos < end)
        {
            int available = end - pos;
            byte type = data[pos];
            if (type == 0x53 && _sid is null)
            {
                if (available < 16) break;
                int length = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(pos + 4));
                if (length is < 16 or > 65551)
                {
                    events.Add(Notice("[invalid SMP length]"));
                    pos = end;
                    break;
                }
                if (available < length) break;
                ushort sid = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos + 2));
                byte flags = data[pos + 1];
                if ((flags & 5) != 0 && _channels.Remove(sid, out var old)) events.AddRange(old.Finish());
                if ((flags & 8) != 0)
                {
                    if (!_channels.TryGetValue(sid, out var stream))
                        _channels[sid] = stream = new TraceDecoder(_session, sid);
                    events.AddRange(stream.Feed(data, pos + 16, length - 16));
                }
                else events.Add(Notice($"SMP {flags switch { 1 => "SYN", 2 => "ACK", 4 => "FIN", _ => $"flags=0x{flags:X2}" }}", sid));
                pos += length;
                continue;
            }
            if (type is >= 0x14 and <= 0x17)
            {
                if (available < 5) break;
                int length = 5 + BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(pos + 3));
                if (available < length) break;
                events.Add(Notice($"TLS record 0x{type:X2} ({length} B, opaque)"));
                pos += length;
                continue;
            }
            if (available < 8) break;
            var header = TdsPacketHeader.TryParse(data.AsSpan(pos))!;
            if (type is < 1 or > 0x12 || header.Length < 8)
            {
                events.Add(Notice($"[invalid frame 0x{type:X2}, skipped {available} B]"));
                pos = end;
                break;
            }
            if (available < header.Length) break;
            var body = data.AsSpan(pos + 8, header.Length - 8).ToArray();
            var tokens = new List<TokenSpan>();
            var details = new List<string>();
            _session.DetailCount = 0;
            _session.Observe = tokens.Add;
            try
            {
                foreach (var line in _assembler.ProcessPacket(header, body, 0, body.Length, _session))
                {
                    details.Add(line);
                    _session.DetailCount++;
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                details.Add($"[decode error: {ex.GetType().Name}: {ex.Message}]");
            }
            finally { _session.Observe = null; }
            events.Add(new(header, body, _sid, details, tokens));
            pos += header.Length;
        }
        if (pos > 0) Buffer.BlockCopy(data, pos, data, 0, end - pos);
        _tail.SetLength(end - pos);
        _tail.Position = end - pos;
        return events;
    }
}
