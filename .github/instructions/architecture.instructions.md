---
applyTo: "**"
---

# Architecture instructions

Read the file responsibilities and state invariants in [ARCHITECTURE.md](../../ARCHITECTURE.md) and the acceptance gates in [TESTING.md](../../TESTING.md). The shipping app is a .NET 8 console project with no external packages. Unit and E2E projects use their own packages. The root compile glob excludes tests.

## Where to add things

| Change | Files to inspect |
|---|---|
| CLI and usage | `Program.cs` argument handling and `PrintUsage`, [README examples](../../README.md#output-formats) and architecture diagrams |
| Forwarding and pins | TcpProxy, TlsSupport, TdsHandshakeStream, FrameWriter, tests/E2E/SqlTests and JdbcProbe |
| TCP and record input | PcapReader and DumpReader. Keep TDS framing inside TraceDecoder |
| TDS or SMP | TdsPacketHeader, TdsPacketType, TraceDecoder, TdsMessageAssembler. Check FrameWriter for TLS boundaries |
| Token or RPC | TdsTokenParser, MetadataReader, TdsColumnParser, WireValue |
| Output | TraceRenderer, TracePacket, TokenSpan, exchange correlation and unit views |
| Unit cases | `tests/Unit/DecoderTests.cs`, `SqlValue.cs` and `TdsMessageBuilder.cs` (also contains `TdsRpcBuilder` and `Wire`) |
| Integration | `tests/E2E/SqlTests.cs`, optional `JdbcProbe.java`, [workflow](../workflows/test.yml), [source check](../scripts/check-sources.sh) and [container script](../scripts/sql-regression.sh) |

Keep `tree` as the default view. `timeline` and `exchange` opt in through `--format`. All three use the same decoded packets and accept `--hex`.

Keep the read sequence reservation before forwarding. Defer exchange correlation until ordered emission. Evaluate each deferred output block once. Keep the next field or token in regression inputs so tests catch cursor errors. Add unit tests for protocol behavior and E2E tests for transport, real negotiation and driver behavior. Local E2E tests require `TDS_TEST_CERT`. PRs automatically exercise SQL Server 2025. Keep extra versions and JDBC on demand, and the offline suite independent of SQL Server.
