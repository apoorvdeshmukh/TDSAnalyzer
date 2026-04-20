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
        var c2sAssembler = new TdsMessageAssembler();
        var s2cAssembler = new TdsMessageAssembler();

        while (true)
        {
            int metaRead = await ReadExactAsync(fs, metaBuf, 0, 13);
            if (metaRead < 13) break;

            long timestamp = 0;
            for (int i = 0; i < 8; i++)
                timestamp = (timestamp << 8) | metaBuf[i];

            var dt = DateTimeOffset.FromUnixTimeMilliseconds(timestamp).LocalDateTime;
            bool isC2S = metaBuf[8] == 0;
            string direction = isC2S ? "CLIENT --> SERVER" : "SERVER --> CLIENT";
            var assembler = isC2S ? c2sAssembler : s2cAssembler;

            int packetLen = (metaBuf[9] << 24) | (metaBuf[10] << 16) | (metaBuf[11] << 8) | metaBuf[12];

            byte[] packetData = new byte[packetLen];
            int dataRead = await ReadExactAsync(fs, packetData, 0, packetLen);
            if (dataRead < packetLen) break;

            packetNumber++;

            // Extract TDS packets from this dump entry (handles both inspect and passthrough dumps)
            int pos = 0;
            while (pos + TdsPacketHeader.HeaderSize <= packetLen)
            {
                var header = TdsPacketHeader.TryParse(packetData.AsSpan(pos, TdsPacketHeader.HeaderSize));
                if (header is null || header.Length < TdsPacketHeader.HeaderSize || header.Length > 65535)
                    break;

                byte typeByte = packetData[pos];
                if (typeByte < 0x01 || typeByte > 0x12)
                    break;

                if (pos + header.Length > packetLen)
                    break; // Incomplete packet

                Console.WriteLine($"[{dt:HH:mm:ss.fff}] #{packetNumber} {direction} | {header}");

                int payloadLen = header.Length - TdsPacketHeader.HeaderSize;
                if (payloadLen > 0)
                {
                    foreach (string line in assembler.ProcessPacket(header, packetData, pos + TdsPacketHeader.HeaderSize, payloadLen))
                        Console.WriteLine(line);

                    if (hexDump)
                    {
                        Console.WriteLine("  Hex dump:");
                        WriteHexDump(packetData, pos + TdsPacketHeader.HeaderSize, payloadLen);
                    }
                }

                pos += header.Length;
            }

            // If nothing was parsed as TDS packets, show as raw chunk
            if (pos == 0)
            {
                Console.WriteLine($"[{dt:HH:mm:ss.fff}] #{packetNumber} {direction} | Raw data: {packetLen} bytes");
                if (hexDump)
                {
                    Console.WriteLine("  Hex dump:");
                    WriteHexDump(packetData, 0, packetLen);
                }
            }
        }

        Console.WriteLine($"\n[INFO] Read {packetNumber} entries from {filePath}");
    }

    private static void WriteHexDump(byte[] data, int offset, int length)
    {
        const int bytesPerLine = 16;
        for (int i = 0; i < length; i += bytesPerLine)
        {
            int lineLen = Math.Min(bytesPerLine, length - i);
            string hex = string.Join(" ", data.Skip(offset + i).Take(lineLen).Select(b => $"{b:X2}"));
            string ascii = new string(data.Skip(offset + i).Take(lineLen).Select(b => b >= 32 && b < 127 ? (char)b : '.').ToArray());
            Console.WriteLine($"    {i:X4}  {hex,-47}  {ascii}");
        }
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
