---
applyTo: "**"
---

# Architecture instructions

Read the file responsibilities and state invariants in [ARCHITECTURE.md](../../ARCHITECTURE.md) and the acceptance gates in [TESTING.md](../../TESTING.md). The shipping app is a .NET 8 console project with no external packages. Unit and E2E projects use their own packages. The root compile glob excludes tests.

## Where to add things

| Change | Files to inspect |
|---|---|
| CLI, including `--format` and `--loopback` | Program.cs, README, ARCHITECTURE and CLI help |
| Forwarding and pins | TcpProxy, TlsSupport, TdsHandshakeStream, FrameWriter, tests/E2E/SqlTests and JdbcProbe |
| TCP and record input | PcapReader and DumpReader. Keep TDS framing inside TraceDecoder |
| TDS or SMP | TdsPacketHeader, TdsPacketType, TraceDecoder, TdsMessageAssembler. Check FrameWriter for TLS boundaries |
| Token or RPC | TdsTokenParser, MetadataReader, TdsColumnParser, WireValue |
| Output | TraceRenderer, TracePacket, TokenSpan, exchange correlation and unit views |
| Coverage | tests/Unit/DecoderTests, SqlValue, TdsMessageBuilder, TdsRpcBuilder, tests/E2E/SqlTests and JdbcProbe, TESTING.md and .github/workflows/test.yml |

Keep the read sequence reservation before forwarding. Defer exchange correlation until ordered emission. Evaluate each deferred output block once. Keep the next field or token in regression inputs so tests catch cursor errors. Add unit tests for protocol behavior and opt-in E2E tests for transport, real negotiation and driver behavior. Do not introduce a SQL Server requirement into the offline suite.
