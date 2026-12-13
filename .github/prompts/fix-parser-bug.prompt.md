---
description: "Diagnose TDS framing, token alignment and rendering issues"
---

# Fix a TDS parser bug

Follow [AGENTS.md](../../AGENTS.md), the [architecture diagrams](../../ARCHITECTURE.md) and the [protocol guide](../instructions/tds-protocol.instructions.md).

## Reproduce

1. Start with a failing typed test from [CONTRIBUTING.md](../../CONTRIBUTING.md). Use a read-only SQL case for behavior that depends on a driver or negotiated feature.
2. If necessary, reproduce with disposable data in a local [proxy session](../../README.md#how-to-run). Add `--dump capture --log capture`. For encrypted traffic use [live interception](../../README.md#tls-interception) with a server pin. Never commit a dump, encoded packet, key or credential.
3. Replay locally with `dotnet run -- --read capture_001.tdscap --format tree`. Add `--hex` only when necessary and protect the output. Record direction, SID, packet and last valid token. Token offsets start in the assembled message body. They are different from file offsets and TCP sequence numbers.

## Isolate the cause

- Compare `TracePacket.Tokens` and `Details` with the displayed output. If only one view fails, check `TraceRenderer` and `ExchangeTracker` first.
- For missing or interleaved data, check TCP reassembly, stream splits, SMP length and SID, EOM and per-direction state. A raw TLS record is opaque.
- For a shifted token, inspect the preceding field in [MS-TDS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/). Check DONE width, RETURNVALUE inline fields, negotiated CEK metadata and classification version.
- For incorrect values, check collation, precision, scale, vector byte length, NBCROW bitmap and PLP null, empty and unknown-length cases. Use [SqlClient](https://github.com/dotnet/SqlClient) or [JDBC](https://github.com/microsoft/mssql-jdbc) to compare driver behavior.

## Correct and verify

Validate remaining bytes before reading. Use explicit byte order. Stop with a diagnostic when a boundary is unknown. Keep the correction in the shared decoder unless the defect is specific to input or presentation.

Assert the exact value, consumed bytes and the next field or token. Exercise truncation and every split for framing changes. Run the [offline suite](../../TESTING.md#fast-path-for-every-change) and relevant [live tests](../../TESTING.md#integration-tests). Update the coverage inventory and affected instructions. Report skips.
