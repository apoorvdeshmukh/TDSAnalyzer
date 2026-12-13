namespace TDSAnalyzer.Tds;

/// <summary>
/// Represents the 8-byte TDS packet header.
/// </summary>
public sealed class TdsPacketHeader
{
    /// <summary>Packet type byte (e.g. 0x01 = SQL Batch).</summary>
    public byte Type { get; init; }

    /// <summary>Status flags (e.g. 0x01 = EOM).</summary>
    public byte Status { get; init; }

    /// <summary>Total packet length in bytes, including the 8-byte header.</summary>
    public ushort Length { get; init; }

    /// <summary>Server Process ID (big-endian).</summary>
    public ushort Spid { get; init; }

    /// <summary>Packet sequence number.</summary>
    public byte PacketId { get; init; }

    /// <summary>Window byte (currently unused, always 0x00).</summary>
    public byte Window { get; init; }

    public const int HeaderSize = 8;

    /// <summary>Returns true when the EOM (End of Message) status bit is set.</summary>
    public bool IsEndOfMessage => (Status & 0x01) != 0;

    /// <summary>Human-readable name for the packet type.</summary>
    public string TypeName => TdsPacketTypeExtensions.GetName(Type);

    /// <summary>
    /// Attempts to parse the 8-byte TDS header from <paramref name="buffer"/>.
    /// Returns <c>null</c> if fewer than 8 bytes are available.
    /// </summary>
    public static TdsPacketHeader? TryParse(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < HeaderSize)
            return null;

        return new TdsPacketHeader
        {
            Type = buffer[0],
            Status = buffer[1],
            Length = (ushort)((buffer[2] << 8) | buffer[3]),
            Spid = (ushort)((buffer[4] << 8) | buffer[5]),
            PacketId = buffer[6],
            Window = buffer[7]
        };
    }

    [Flags]
    public enum PacketStatus : byte { EOM = 1, IGNORE = 2, RESETCONNECTION = 8, RESETCONNECTIONSKIPTRAN = 16 }
    public string StatusText => $"0x{Status:X2} ({(PacketStatus)(Status & 0x1B)})";

    public override string ToString() =>
        $"Type: {TypeName} (0x{Type:X2}) | Status: {StatusText} | Length: {Length} | SPID: {Spid} | PacketID: {PacketId}";
}
