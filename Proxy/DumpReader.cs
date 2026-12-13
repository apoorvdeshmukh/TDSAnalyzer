using TDSAnalyzer.Tds;

namespace TDSAnalyzer.Proxy;

/// <summary>
/// Reads and displays .tdscap dump files in human-readable format.
/// </summary>
public static class DumpReader
{
    public static async Task ReadDumpAsync(string filePath, bool verbose, bool hexDump)
    {
        if (!File.Exists(filePath))
        {
            Console.Error.WriteLine($"File not found: {filePath}");
            return;
        }

        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] metaBuf = new byte[13];
        int packetNumber = 0;

        // Per-direction message assemblers for multi-packet TDS messages
        var tracker = new ExchangeTracker();
        var c2s = new TraceDecoder();
        var s2c = new TraceDecoder();

        while (true)
        {
            int metaRead = await ReadExactAsync(fs, metaBuf, 0, 13);
            if (metaRead == 0) break;
            if (metaRead < 13) { Console.WriteLine("[truncated dump header]"); break; }

            long timestamp = 0;
            for (int i = 0; i < 8; i++)
                timestamp = (timestamp << 8) | metaBuf[i];

            if (timestamp is < -62135596800000 or > 253402300799999 || metaBuf[8] > 1)
            {
                Console.WriteLine("[invalid dump timestamp or direction]");
                break;
            }
            var dt = DateTimeOffset.FromUnixTimeMilliseconds(timestamp).LocalDateTime;
            bool isC2S = metaBuf[8] == 0;
            string direction = isC2S ? "CLIENT --> SERVER" : "SERVER --> CLIENT";
            var decoder = isC2S ? c2s : s2c;

            int packetLen = (metaBuf[9] << 24) | (metaBuf[10] << 16) | (metaBuf[11] << 8) | metaBuf[12];

            if (packetLen < 0 || packetLen > 16 * 1024 * 1024 || packetLen > fs.Length - fs.Position)
            {
                Console.WriteLine("[invalid or truncated dump entry]");
                break;
            }
            byte[] packetData = new byte[packetLen];
            if (await ReadExactAsync(fs, packetData, 0, packetLen) < packetLen) break;
            packetNumber++;
            foreach (var packet in decoder.Feed(packetData, 0, packetLen))
                foreach (var line in TraceRenderer.Render(packet, $"[{dt:HH:mm:ss.fff}] #{packetNumber} {direction}", hexDump, tracker))
                    Console.WriteLine(line);
        }
        foreach (var pending in c2s.Finish().Concat(s2c.Finish()))
            Console.WriteLine(pending.Diagnostic);

        Console.WriteLine($"\n[INFO] Read {packetNumber} entries from {filePath}");
    }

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
