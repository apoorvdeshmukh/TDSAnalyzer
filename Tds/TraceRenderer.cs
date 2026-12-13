namespace TDSAnalyzer.Tds;

public enum TraceFormat { Tree, Timeline, Exchange }

/// <summary>One instance per physical connection. Pair requests by logical session.</summary>
public sealed class ExchangeTracker
{
    private readonly Dictionary<int, int> _current = new();
    private int _next;

    public string Label(TracePacket packet)
    {
        if (packet.Header is not { } header) return "";
        int sid = packet.Sid ?? -1;
        if (header.Type is 1 or 3 or 7 or 14 && header.IsEndOfMessage)
            _current[sid] = ++_next;
        if (!_current.TryGetValue(sid, out int id)) return "";
        if (header.Type == 4 && header.IsEndOfMessage && packet.Tokens.LastOrDefault()?.Type is 0xFD or 0xFE)
            _current.Remove(sid);
        return $"  Q{id:D4}";
    }
}

public static class TraceRenderer
{
    public static TraceFormat Format { get; set; }
    private const int PreviewRows = 20;

    private static string Safe(string line) => line.Replace("\r", "\\r").Replace("\n", "\\n").Replace("\u001B", "\\e");

    public static IEnumerable<string> Render(TracePacket packet, string prefix, bool hex = false,
        ExchangeTracker? exchanges = null, TraceFormat? view = null)
    {
        var format = view ?? Format;
        if (packet.Sid is ushort sid) prefix += $" [SID {sid}]";
        if (packet.Header is not { } header)
        {
            yield return $"{prefix}  {packet.Diagnostic}";
            yield break;
        }
        prefix += exchanges?.Label(packet);
        int rows = packet.Tokens.Count(t => t.Values != null);
        string summary = $"{prefix}  {header.TypeName}";
        if (rows > 0) summary += $"  {rows} {(rows == 1 ? "row" : "rows")}";
        if (format == TraceFormat.Timeline)
        {
            var highlights = packet.Details.Select(x => x.Trim()).Where(x =>
                x.StartsWith("SQL:") || x.StartsWith("RPC:") || x.Contains("ERROR") ||
                x.Contains("truncated") || x.Contains("unsupported") || x.StartsWith('['));
            string text = Safe(string.Join("  ", highlights));
            if (text.Length > 160) text = text[..159] + "…";
            var last = packet.Tokens.LastOrDefault();
            if (last?.Type is 0xFD or 0xFE or 0xFF)
                text += $"  {TdsTokenType.GetName(last.Type)} count={last.Count?.ToString() ?? "unavailable"}";
            if ((header.Status & 0x1A) != 0) text += $"  {header.StatusText}";
            yield return $"{summary}  {header.Length} B  {text.Trim()}".TrimEnd();
        }
        else if (header.IsEndOfMessage || format == TraceFormat.Tree || packet.Details.Count != 0)
        {
            bool tree = format == TraceFormat.Tree;
            yield return tree ? $"{summary}  {header.Length} B" : summary;
            if (tree)
                yield return $"  ├─ Header  0x{header.Type:X2}  {header.StatusText}  SPID {header.Spid}  Packet {header.PacketId}";
            foreach (var line in Body(packet, tree))
                yield return (tree ? "  │  " : "  ") + Safe(line);
            if (tree) yield return header.IsEndOfMessage ? "  └─ End of message" : "  └─ Continued";
        }
        if (hex)
            for (int offset = 0; offset < packet.Payload.Length; offset += 16)
                yield return $"    {offset:X4}  {BitConverter.ToString(packet.Payload, offset, Math.Min(16, packet.Payload.Length - offset)).Replace('-', ' ')}";
    }

    private static IEnumerable<string> Body(TracePacket packet, bool tree)
    {
        int detail = 0;
        var tokens = packet.Tokens;
        for (int i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (token.Values != null)
            {
                int start = i;
                var preview = new List<string?[]>();
                while (i < tokens.Count && tokens[i].Columns == token.Columns && tokens[i].Values is { } row)
                {
                    if (preview.Count < PreviewRows)
                    {
                        if (tree) yield return $"+{tokens[i].Offset:X4}  {tokens[i].Length} B  {TdsTokenType.GetName(tokens[i].Type)}";
                        preview.Add(row);
                    }
                    i++;
                }
                foreach (var line in TdsColumnParser.FormatResultSetTable(token.Columns!, preview)) yield return line;
                if (i - start > PreviewRows) yield return $"… {i - start - PreviewRows} additional rows";
                i--;
                continue;
            }
            while (detail < token.DetailIndex) yield return packet.Details[detail++].Trim();
            if (detail >= packet.Details.Count) continue;
            string label = packet.Details[detail++].Trim();
            if (tree) yield return $"+{token.Offset:X4}  {token.Length} B  {label}";
            else if (token.Type != TdsTokenType.ColMetadata || i + 1 == tokens.Count || tokens[i + 1].Values == null)
                yield return label;
        }
        while (detail < packet.Details.Count) yield return packet.Details[detail++].TrimEnd();
    }
}
