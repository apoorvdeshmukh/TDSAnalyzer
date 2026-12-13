# GitHub Copilot Instructions for TDSAnalyzer

## Project Overview

TDSAnalyzer is a lightweight, **zero-dependency** .NET 8 TDS protocol inspection proxy and offline analyzer for SQL Server. It sits between a TDS client (SSMS, SqlClient, etc.) and SQL Server, providing real-time human-readable packet analysis, per-connection logging, and binary capture files (`.tdscap`).

**Repository**: `apoorvdeshmukh/TDSAnalyzer`

## Project structure and coding rules

Read [AGENTS.md](../AGENTS.md), [ARCHITECTURE.md](../ARCHITECTURE.md) and [TESTING.md](../TESTING.md). The architecture file owns the full responsibility map. The .NET 8 CLI stays dependency-free. Test-only packages belong in tests/Unit or tests/E2E.

- Proxy/FrameWriter separates TLS writes. Tds/TraceDecoder frames all inputs and demultiplexes SMP. Tds/TraceRenderer owns the default tree and opt-in timeline and exchange views.
- Tds/MetadataReader reads nested structures. Tds/WireValue owns PLP, decimal and code pages. TryTypeInfo and ReadValues share scalar semantics across RPCs and row tokens.
- Keep file-scoped namespaces and nullable annotations. Prefer spans and BinaryPrimitives. Validate lengths before advancing. Return diagnostics on unsupported input.
- Test before changing behavior. Run dotnet test tests/Unit. Use the opt-in integration suite for actual server, MARS and TLS behavior. Use test builders for synthetic cases and live SQL queries for regressions. No checked-in packet data. Run extended compatibility only on demand.
- MS-TDS is authoritative. Prefer feature negotiation over inference. Targets are 7.4 and 8.0. Captures without negotiation are best effort.

## Common Pitfalls

1. **DONE token size**: TDS 7.2+ DONE body is 12 bytes, not 8. Reading only 8 bytes leaves 4 garbage bytes that get misread as token `0x00`.
2. **Parameter name `@` prefix**: Wire names already include `@`. Use `name.StartsWith('@') ? name : $"@{name}"` to avoid `@@`.
3. **CekTable in COLMETADATA**: When Always Encrypted is negotiated (e.g., SSMS connections), COLMETADATA contains a CekTable between the column count and first column definition. Use FEATUREEXTACK when present. Retry only for captures missing the negotiation.
4. **TLS-wrapped packets**: Without `--tls`, Login7 and subsequent data are encrypted. The proxy detects TLS ApplicationData (`0x17`) and logs it clearly rather than attempting to parse ciphertext. With `--tls` the proxy terminates TLS on both legs and parses plaintext TDS.
5. **PLP (Partially Length-Prefixed) data**: Large values (NVARCHAR(MAX), VARBINARY(MAX), XML) use PLP encoding with `0xFFFFFFFFFFFFFFFE` sentinel for unknown length, followed by chunks (4B chunk length + data) terminated by a zero-length chunk.
6. **Server PreLogin response uses Type=0x04**: The server's reply to the client PreLogin packet rides in a `TabularResult` packet (MS-TDS §2.2.4.2) but contains a PreLogin option list, not tokens. `TdsMessageAssembler` detects this by content (first byte 0x00–0x07 or 0x14–0x17) and dispatches to `ParsePreLogin`. Routing by header `Type` alone produces a bogus `Token: 0x00 (unrecognized)`.
7. **RETURNVALUE has no length prefix**: It's `ParamOrdinal(2) + ParamName(B_VARCHAR) + Status(1) + UserType(4) + Flags(2) + TYPE_INFO + Value`. Treating the leading 2 bytes as a token length corrupts the stream. Decode the value with `TryReadTypedValue` on a local cursor (`valuePos`) — on an unsupported type it returns null with the cursor partly advanced, and the stream must stop (the next token boundary is unknown).
8. **TLS Finished is encrypted**: After `ChangeCipherSpec (0x14)` on a side, subsequent Handshake records on that side are ciphertext. `ParseTlsRecords` tracks this and reports "(encrypted, likely Finished)" instead of decoding the byte at offset 5.
9. **Concurrent log interleave & ordering**: The proxy runs C→S and S→C forwarding tasks in parallel, sharing one `ConnectionLogger`. Per-packet output must (a) reserve a sequence number via `ConnectionLogger.NextSequence()` immediately after `ReadAsync` returns — BEFORE any await — so the sequence reflects byte-arrival order, and (b) be written through `ConnectionLogger.WriteOrdered(sequence, lines)` so later-sequence blocks are held back until earlier ones arrive. Using `WriteLine` per-line, or capturing the sequence after the forward await, lets the two directions interleave or appear out of order (e.g. a server response logged before the client request that caused it). `WriteLines` is reserved for connection-level events (open, close, errors) that bypass sequencing. A static `_consoleLock` inside `ConnectionLogger` additionally guarantees that a connection's multi-line block emits atomically to the console even when other connections are writing concurrently.
10. **One TDS packet per TLS record (`--tls`)**: `SslStream` coalesces several received TLS records into one `ReadAsync`. Writing that chunk to an `SslStream` destination as a single `Write` produces one oversized TLS record, and SNI-based clients (System.Data.SqlClient) drop the connection. `FrameWriter.WriteAsync` writes at most one TDS or SMP frame per write for any `SslStream` destination; never forward decrypted chunks to an `SslStream` in one call.
11. **Don't touch the certificate after the validation callback (`--tls`)**: `SslStream` disposes the `X509Certificate` passed to `RemoteCertificateValidationCallback` once a failed handshake completes. Capture the thumbprint/strings/bools inside the callback instead of keeping the object.
12. **`TdsHandshakeStream` must not over-read**: It exposes TLS handshake records wrapped in TDS packets. Reads must stop at the current packet boundary so bytes after the handshake (Login7 ciphertext, plaintext in login-only mode) stay in the raw socket stream.
13. **TLS version per leg (`--tls`)**: TDS 7.x legs are forced to TLS 1.2 (the TDS-wrapped handshake predates TLS 1.3 support); only strict TDS 8.0 (TLS-first, ALPN `tds/8.0`) uses `SslProtocols.None`. In login-only mode (server ENCRYPTION = OFF) TLS ends after Login7 without a `close_notify`; the raw sockets continue in plaintext.
14. **Windows Schannel needs a persisted key (`--tls`)**: certificates built from PEM (`CreateFromPem*`) or generated in memory have ephemeral keys that `SslStream` server authentication can't use on Windows. `TlsSupport.WithUsableKey` round-trips them through PKCS#12 (`Export(Pfx, pw)` → `new X509Certificate2(bytes, pw, Exportable)`); apply it to every new proxy-certificate source. Certificate inputs must stay file-based (no Windows cert store) so behaviour is the same on Windows, Linux and macOS.
15. **Vector TYPE_INFO maxLen is bytes, not dimensions**: `F5 14 00 00` = `vector(3)` (20 = 8 + 3×4), `F5 40 1F 00` = `vector(1998)`. The trailing byte is the element type (`0x00` float32 = 4 B, `0x01` float16 = 2 B), not a "properties" flag. Always derive N with `TdsColumnParser.FormatVectorType(maxLen, elementType)`; printing maxLen directly gives `vector(20)` / `vector(8000)`. A NULL vector value carries no header, so its dimensions can only come from TYPE_INFO.
16. **Big char/binary type bytes**: `0xA5` varbinary, `0xA7` varchar, `0xAD` binary(n), `0xAF` char(n) (`TdsDataType`). Only the char types (`0xA7`, `0xAF`) carry the 5-byte collation after maxLen; `0xA5`/`0xAD` do not. Mixing them up in `TryReadTypedValue` shows wrong types/values and, for OUTPUT params, leaves collation bytes that get read as a bogus token (e.g. `Token: 0xD0 (unrecognized)`).
17. **Bulk Load (0x07) is reassembled**: the rows arrive as COLMETADATA + ROW/NBCROW + DONE in one multi-packet message, so `TdsMessageAssembler` buffers it and `ParseBulkLoad` feeds it to `ParseTabularResult`. Buffering is capped at `MaxBulkLoadDecodeBytes` (4 MB); past that only the size is logged. `SqlBulkCopy` declares `json` columns as `varchar(max)` (0xA7 PLP), not native `0xF4`.

18. Decimal magnitude width can differ from declared precision. Use WireValue.Decimal. Never use System.Decimal as a full-width accumulator.
19. SMP uses session ID at +2 and length at +4. Keep one decoder per SID and direction.
20. Always consume the empty PLP terminator. Preserve the next scalar or token.

## Build and Run

```bash
# Build
dotnet build

# Unit tests
dotnet test tests/Unit

# Run as proxy
dotnet run -- --server <sqlserver> --server-port 1433 --listen-port 11433 --verbose --dump capture --log capture

# Read offline capture
dotnet run -- --read capture_001.tdscap --verbose
```

## Documentation Maintenance

When making code changes, **always check whether the following files need updates** and apply them in the same commit:

| File | Update When |
|------|-------------|
| `.github/copilot-instructions.md` | Project structure changes, new hard constraints, new coding conventions, new pitfalls discovered |
| `.github/instructions/architecture.instructions.md` | New files added, file responsibilities change, data flow changes, new "where to add things" entries needed |
| `.github/instructions/tds-protocol.instructions.md` | New token types, new data types, TYPE_INFO encoding changes, new feature extension IDs, wire format corrections |
| `.github/prompts/add-tds-type.prompt.md` | Steps for adding a type change (e.g., new parser file, new method signature) |
| `.github/prompts/fix-parser-bug.prompt.md` | New categories of parser bugs discovered, new diagnostic techniques |
| `ARCHITECTURE.md` | Any structural or behavioral change visible to users (new CLI flags, new token support, new packet types, new output formats) |
| `README.md` | New CLI flags, new features, new usage examples, changed build instructions |

Update the architecture file map, testing inventory, relevant instructions and CLI help with each behavior change.
