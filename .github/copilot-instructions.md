# GitHub Copilot Instructions for TDSAnalyzer

## Project Overview

TDSAnalyzer is a lightweight, **zero-dependency** .NET 8 TDS protocol inspection proxy and offline analyzer for SQL Server. It sits between a TDS client (SSMS, SqlClient, etc.) and SQL Server, providing real-time human-readable packet analysis, per-connection logging, and binary capture files (`.tdscap`).

**Repository**: `apoorvdeshmukh/TDSAnalyzer`

## Project Structure

```
TDSAnalyzer/
├── Program.cs                  # CLI entry point, argument parsing
├── Proxy/
│   ├── TcpProxy.cs             # Core proxy engine, per-connection logging, TLS interception flow
│   ├── TlsSupport.cs           # Proxy certificate generation/loading, SQL Server cert pinning
│   ├── TdsHandshakeStream.cs   # Wraps TLS handshake records in TDS packets (TDS 7.x)
│   ├── DumpReader.cs           # Offline .tdscap binary file reader
│   └── PcapReader.cs           # Offline Wireshark .pcap / .pcapng reader + TCP reassembly
├── Tds/
│   ├── TdsPacketType.cs        # TDS packet type enum (0x01–0x12)
│   ├── TdsPacketHeader.cs      # 8-byte TDS header parser
│   ├── TdsMessageAssembler.cs  # Multi-packet message reassembly
│   ├── TdsTokenParser.cs       # Token stream + RPC + Login7 + PreLogin parser
│   └── TdsColumnParser.cs      # COLMETADATA / ROW / NBCROW decoding, table display
├── ARCHITECTURE.md             # Detailed architecture documentation
└── TDSAnalyzer.csproj          # .NET 8, no external dependencies
```

## Hard Constraints

1. **Zero NuGet dependencies** — Pure .NET 8 runtime only. No external packages allowed.
2. **Single project** — No test projects, no libraries. One console app.
3. **Target framework** — `net8.0` only. Do not add additional TFMs.
4. **Namespace** — All code uses `TDSAnalyzer` root namespace (`TDSAnalyzer.Tds`, `TDSAnalyzer.Proxy`).
5. **Nullable** — Nullable reference types are enabled. Respect nullability annotations.

## Coding Conventions

- Use `file-scoped namespaces` (`namespace X;` not `namespace X { }`).
- Use `init` properties on records and data classes where appropriate.
- Prefer `ReadOnlySpan<byte>` and `BinaryPrimitives` for binary parsing over `BinaryReader`.
- Use `yield return` for streaming output lines (parsers return `IEnumerable<string>`).
- Log output format: `[Conn#001]   Token: NAME (0xNN) | field: value` — consistent indentation and hex formatting.
- Keep all TDS constants in their respective files (`TdsPacketType.cs` for packet types, `TdsColumnParser.cs` for `TdsDataType` enum, `TdsTokenParser.cs` top section for token types).

## Key Architecture Patterns

### Parser Output Convention
All parsers (`TdsTokenParser`, `TdsColumnParser`) return `IEnumerable<string>` — one line per log entry. They never write to Console directly. The caller (`TcpProxy` or `DumpReader`) handles output routing to console, log file, or both.

### Multi-Packet Message Assembly
TDS messages can span multiple TCP packets. `TdsMessageAssembler` buffers payloads until the EOM (End of Message) flag is set in the TDS header, then passes the complete payload to the appropriate parser. This applies to:
- **TabularResult** (0x04) — server responses
- **RPC Request** (0x03) — client procedure calls
- **SQL Batch** (0x01) — client SQL text
- **Bulk Load** (0x07) — client bulk-insert rows (same token stream as a result set); buffered and decoded up to 4 MB, larger messages log size only

### Binary Parsing Pattern
All parsers track position with a mutable `int pos` variable and advance it manually:
```csharp
int pos = offset;
ushort value = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos)); pos += 2;
```
Bounds checking: `if (pos + N > end) yield break;` before every read.

### RPC Parameter Parsing
`TryReadRpcParam()` in `TdsTokenParser.cs` reads the name and status flags, then calls `TryReadTypedValue()` for TYPE_INFO + value. RETURNVALUE uses the same `TryReadTypedValue()`. It returns a `RpcParam` record with `(Name, TypeName, DisplayValue, StringValue, IntValue, IsOutput, IsDefault)`. New data types must be added in `TryReadTypedValue` AND in `TdsColumnParser` for result set decoding.

## TDS Protocol Reference

- **Specification**: [MS-TDS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds)
- **TDS version**: This tool targets TDS 7.4 (version `0x74000004`), used by SQL Server 2012+.
- **Token body sizes**: DONE/DONEPROC/DONEINPROC have **12-byte** bodies in TDS 7.2+ (status 2B + curcmd 2B + rowcount 8B). Not 8 bytes.
- **RETURNVALUE (0xAC)**: Complex token — ParamOrdinal(2B) + ParamName(B_VARCHAR) + Status(1B) + UserType(4B) + Flags(2B) + TYPE_INFO + Value. NOT a simple ushort-length-prefixed token. TYPE_INFO + Value are decoded by the same `TryReadTypedValue` as RPC parameters.
- **VECTOR type (0xF5)**: TYPE_INFO is 2B maxLen + 1B element type (`0x00` float32, `0x01` float16); maxLen is the value size in **bytes** (8 + dims × elementSize), not the dimension count. Value is 2B actualLen (`0xFFFF` = NULL) + SqlVector binary format — 8-byte header (magic `0xA9` + version `0x01` + dimensions 2B LE + elementType 1B + reserved 3B) followed by the elements. Type is named `vector(N)` / `vector(N, float16)` via `TdsColumnParser.FormatVectorType`.
- **SqlClient source reference**: [dotnet/SqlClient TdsEnums.cs](https://github.com/dotnet/SqlClient/blob/main/src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/TdsEnums.cs) for authoritative constant values.

## Common Pitfalls

1. **DONE token size**: TDS 7.2+ DONE body is 12 bytes, not 8. Reading only 8 bytes leaves 4 garbage bytes that get misread as token `0x00`.
2. **Parameter name `@` prefix**: Wire names already include `@`. Use `name.StartsWith('@') ? name : $"@{name}"` to avoid `@@`.
3. **CekTable in COLMETADATA**: When Always Encrypted is negotiated (e.g., SSMS connections), COLMETADATA contains a CekTable between the column count and first column definition. Parser uses a two-pass approach: try without CekTable first, retry with CekTable skip on failure.
4. **TLS-wrapped packets**: Without `--tls`, Login7 and subsequent data are encrypted. The proxy detects TLS ApplicationData (`0x17`) and logs it clearly rather than attempting to parse ciphertext. With `--tls` the proxy terminates TLS on both legs and parses plaintext TDS.
5. **PLP (Partially Length-Prefixed) data**: Large values (NVARCHAR(MAX), VARBINARY(MAX), XML) use PLP encoding with `0xFFFFFFFFFFFFFFFE` sentinel for unknown length, followed by chunks (4B chunk length + data) terminated by a zero-length chunk.
6. **Server PreLogin response uses Type=0x04**: The server's reply to the client PreLogin packet rides in a `TabularResult` packet (MS-TDS §2.2.4.2) but contains a PreLogin option list, not tokens. `TdsMessageAssembler` detects this by content (first byte 0x00–0x07 or 0x14–0x17) and dispatches to `ParsePreLogin`. Routing by header `Type` alone produces a bogus `Token: 0x00 (unrecognized)`.
7. **RETURNVALUE has no length prefix**: It's `ParamOrdinal(2) + ParamName(B_VARCHAR) + Status(1) + UserType(4) + Flags(2) + TYPE_INFO + Value`. Treating the leading 2 bytes as a token length corrupts the stream. Decode the value with `TryReadTypedValue` on a local cursor (`valuePos`) — on an unsupported type it returns null with the cursor partly advanced, and the stream must stop (the next token boundary is unknown).
8. **TLS Finished is encrypted**: After `ChangeCipherSpec (0x14)` on a side, subsequent Handshake records on that side are ciphertext. `ParseTlsRecords` tracks this and reports "(encrypted, likely Finished)" instead of decoding the byte at offset 5.
9. **Concurrent log interleave & ordering**: The proxy runs C→S and S→C forwarding tasks in parallel, sharing one `ConnectionLogger`. Per-packet output must (a) reserve a sequence number via `ConnectionLogger.NextSequence()` immediately after `ReadAsync` returns — BEFORE any await — so the sequence reflects byte-arrival order, and (b) be written through `ConnectionLogger.WriteOrdered(sequence, lines)` so later-sequence blocks are held back until earlier ones arrive. Using `WriteLine` per-line, or capturing the sequence after the forward await, lets the two directions interleave or appear out of order (e.g. a server response logged before the client request that caused it). `WriteLines` is reserved for connection-level events (open, close, errors) that bypass sequencing. A static `_consoleLock` inside `ConnectionLogger` additionally guarantees that a connection's multi-line block emits atomically to the console even when other connections are writing concurrently.
10. **One TDS packet per TLS record (`--tls`)**: `SslStream` coalesces several received TLS records into one `ReadAsync`. Writing that chunk to an `SslStream` destination as a single `Write` produces one oversized TLS record, and SNI-based clients (System.Data.SqlClient) drop the connection. `WritePacketAlignedAsync` writes one TDS packet per `Write` for any `SslStream` destination; never forward decrypted chunks to an `SslStream` in one call.
11. **Don't touch the certificate after the validation callback (`--tls`)**: `SslStream` disposes the `X509Certificate` passed to `RemoteCertificateValidationCallback` once a failed handshake completes. Capture the thumbprint/strings/bools inside the callback instead of keeping the object.
12. **`TdsHandshakeStream` must not over-read**: It exposes TLS handshake records wrapped in TDS packets. Reads must stop at the current packet boundary so bytes after the handshake (Login7 ciphertext, plaintext in login-only mode) stay in the raw socket stream.
13. **TLS version per leg (`--tls`)**: TDS 7.x legs are forced to TLS 1.2 (the TDS-wrapped handshake predates TLS 1.3 support); only strict TDS 8.0 (TLS-first, ALPN `tds/8.0`) uses `SslProtocols.None`. In login-only mode (server ENCRYPTION = OFF) TLS ends after Login7 without a `close_notify`; the raw sockets continue in plaintext.
14. **Windows Schannel needs a persisted key (`--tls`)**: certificates built from PEM (`CreateFromPem*`) or generated in memory have ephemeral keys that `SslStream` server authentication can't use on Windows. `TlsSupport.WithUsableKey` round-trips them through PKCS#12 (`Export(Pfx, pw)` → `new X509Certificate2(bytes, pw, Exportable)`); apply it to every new proxy-certificate source. Certificate inputs must stay file-based (no Windows cert store) so behaviour is the same on Windows, Linux and macOS.
15. **Vector TYPE_INFO maxLen is bytes, not dimensions**: `F5 14 00 00` = `vector(3)` (20 = 8 + 3×4), `F5 40 1F 00` = `vector(1998)`. The trailing byte is the element type (`0x00` float32 = 4 B, `0x01` float16 = 2 B), not a "properties" flag. Always derive N with `TdsColumnParser.FormatVectorType(maxLen, elementType)`; printing maxLen directly gives `vector(20)` / `vector(8000)`. A NULL vector value carries no header, so its dimensions can only come from TYPE_INFO.
16. **Big char/binary type bytes**: `0xA5` varbinary, `0xA7` varchar, `0xAD` binary(n), `0xAF` char(n) (`TdsDataType`). Only the char types (`0xA7`, `0xAF`) carry the 5-byte collation after maxLen; `0xA5`/`0xAD` do not. Mixing them up in `TryReadTypedValue` shows wrong types/values and, for OUTPUT params, leaves collation bytes that get read as a bogus token (e.g. `Token: 0xD0 (unrecognized)`).
17. **Bulk Load (0x07) is reassembled**: the rows arrive as COLMETADATA + ROW/NBCROW + DONE in one multi-packet message, so `TdsMessageAssembler` buffers it and `ParseBulkLoad` feeds it to `ParseTabularResult`. Buffering is capped at `MaxBulkLoadDecodeBytes` (4 MB); past that only the size is logged. `SqlBulkCopy` declares `json` columns as `varchar(max)` (0xA7 PLP), not native `0xF4`.

## Build and Run

```bash
# Build
dotnet build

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

**Rules:**
1. If you add a new file to the project, add it to the Project Structure section in `copilot-instructions.md` and the File Responsibilities table in `architecture.instructions.md`.
2. If you add a new TDS token or data type, update the token/type tables in `tds-protocol.instructions.md`.
3. If you discover a new parsing pitfall during a bug fix, add it to the Common Pitfalls section in `copilot-instructions.md` and the Common Mistakes section in `tds-protocol.instructions.md`.
4. If you add a new CLI flag, update the CLI Interface section in `ARCHITECTURE.md`, `PrintUsage` in `Program.cs`, the README CLI options (and the "Certificate options" table for `--tls-*` / `--server-cert*` flags), and the "where to add things" table in `architecture.instructions.md`.
5. If you add a new feature extension ID, update the Feature Extension IDs table in both `tds-protocol.instructions.md` and `ARCHITECTURE.md`.
6. Keep all documentation concise — bullet points and tables, not prose.
