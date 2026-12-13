using System.Buffers.Binary;

namespace TDSAnalyzer.Proxy;

/// <summary>Never combine two TDS packets or SMP frames in one TLS write.
/// Carry header progress across reads without delaying partial frames.</summary>
public sealed class FrameWriter
{
    private readonly byte[] _prefix = new byte[8];
    private int _used, _remaining;
    private bool _opaque;

    public async Task WriteAsync(Stream destination, ReadOnlyMemory<byte> input, CancellationToken ct)
    {
        int start = 0, i = 0;
        while (!_opaque && i < input.Length)
        {
            if (_remaining == 0)
            {
                _prefix[_used++] = input.Span[i++];
                bool smp = _prefix[0] == 0x53;
                if (_used < (smp ? 8 : 4)) continue;
                int size = smp ? BinaryPrimitives.ReadInt32LittleEndian(_prefix.AsSpan(4))
                    : BinaryPrimitives.ReadUInt16BigEndian(_prefix.AsSpan(2));
                if (size < (smp ? 16 : 8) || size > 65551)
                {
                    _opaque = true;
                    break;
                }
                _remaining = size - _used;
                _used = 0;
            }
            int take = Math.Min(_remaining, input.Length - i);
            i += take;
            _remaining -= take;
            if (_remaining == 0)
            {
                await destination.WriteAsync(input[start..i], ct);
                start = i;
            }
        }
        if (start < input.Length) await destination.WriteAsync(input[start..], ct);
    }
}
