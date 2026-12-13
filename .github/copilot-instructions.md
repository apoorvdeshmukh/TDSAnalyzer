# TDSAnalyzer repository instructions

Follow [AGENTS.md](../AGENTS.md). The shipping project is a package-free .NET 8 console app. It inspects SQL Server traffic through a live proxy and reads `.tdscap`, PCAP and PCAPNG offline. Test projects own their dependencies.

## Implementation rules

- Use file-scoped namespaces, nullable annotations and bounded reads. Prefer spans and `BinaryPrimitives` for explicit byte order. Avoid advancing a shared cursor until a field is valid.
- Use [MS-TDS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/) for grammar and compare actual driver behavior with SqlClient or JDBC. Primary targets are TDS 7.4 and 8.0. Legacy and midstream captures have limited context.
- Read the [architecture map](../ARCHITECTURE.md) and [protocol guide](instructions/tds-protocol.instructions.md) before changing decoding. Prefer negotiated version and feature state over guesses. Stop with a diagnostic if the next token boundary is unknown.
- Keep the [three views](../README.md#output-formats) on one decoded result. `--format tree` is the default. `timeline` summarizes packets and `exchange` follows request labels. `--hex` adds payload bytes. `--verbose` has no effect on view selection.

## Live traffic

- Without `--tls`, forward bytes unchanged, report opaque TLS records and decode plaintext where available. In login-only mode plaintext resumes after LOGIN7. Interception requires separate TLS sessions for each encrypted leg. Offline replay cannot decrypt TLS records.
- For TDS 7.x interception, avoid reading past a wrapped handshake in `TdsHandshakeStream`. Respect the PRELOGIN encryption result. After login-only TLS, abandon the wrappers without sending TLS shutdown bytes into the plaintext stream. Strict TDS 8.0 starts with TLS and uses ALPN `tds/8.0`.
- Keep `FrameWriter` state across reads. One TLS write may contain part of a TDS or SMP frame. Never combine bytes from adjacent frames in a write.
- Preserve `TlsSupport.WithUsableKey` for generated and PEM keys on Windows. Capture certificate information during the validation callback. Do not retain the callback certificate. The upstream SQL Server pin and the client's proxy pin refer to different certificates.
- Reserve the log sequence immediately after reading, before awaiting forwarding. Pass deferred rendering to `ConnectionLogger.WriteOrdered` so request labels and output blocks follow read order. Use separate state per connection, direction and SMP session as described in the [architecture guide](../ARCHITECTURE.md#state-and-error-handling).

## Verification

Use the [contribution examples](../CONTRIBUTING.md) and [test matrix](../TESTING.md). Keep independent typed writers in `tests/Unit`. Add live SQL cases in `tests/E2E` for negotiation and driver behavior. Never commit packet data or credentials. A PR runs Windows and Linux offline tests and an isolated SQL Server 2025 job. Extended compatibility is manual.

## Documentation maintenance

| Change | Update together |
|---|---|
| CLI, TLS or output | [README](../README.md), `PrintUsage` in [Program.cs](../Program.cs), [architecture](../ARCHITECTURE.md), diagrams and examples |
| Component ownership or data flow | [Architecture instructions](instructions/architecture.instructions.md) and the architecture guide |
| Wire grammar or parser workflow | [Protocol instructions](instructions/tds-protocol.instructions.md), [new type prompt](prompts/add-tds-type.prompt.md), [parser fix prompt](prompts/fix-parser-bug.prompt.md) and token inventory |
| Tests, automation or contributor rules | [TESTING.md](../TESTING.md), [CONTRIBUTING.md](../CONTRIBUTING.md), [AGENTS.md](../AGENTS.md) and these instructions |
