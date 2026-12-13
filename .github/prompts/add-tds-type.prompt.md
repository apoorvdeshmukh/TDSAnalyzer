---
description: "Add support for a SQL Server data type in TDSAnalyzer"
---

# Add a TDS data type

Follow [AGENTS.md](../../AGENTS.md) and the [protocol guide](../instructions/tds-protocol.instructions.md).

1. Identify the type byte, metadata, value layout, null encoding and feature negotiation in [MS-TDS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/). Compare [SqlClient](https://github.com/dotnet/SqlClient) or [JDBC](https://github.com/microsoft/mssql-jdbc) when a driver can send different encodings.
2. Add a failing typed example to `tests/Unit/DecoderTests.cs`. Extend `SqlValue` independently of production code. Use `TdsMessageBuilder` or `TdsRpcBuilder`. Include a following field, a boundary value, null and truncation. Keep packet files and encoded strings out of Git.
3. In `Tds/TdsColumnParser.cs`, add the `TdsDataType` constant where needed. Check `GetFixedLength`, `GetTypeName`, `TryTypeInfo` and `ColumnInfo.SqlType`. Distinguish declared capacity from actual value length.
4. Implement scalar decoding in `ReadValues` or `WireValue`. Check ROW, NBCROW, RPC and RETURNVALUE where legal. `TdsTokenParser.TryReadTypedValue` uses the shared scalar reader for ordinary parameters. Handle any distinct parameter grammar explicitly.
5. Assert decoded values, byte consumption, offsets and a following token. Check the affected [views](../../README.md#output-formats) separately. Keep SQL null, an empty string and the literal `NULL` distinct.
6. For negotiated types, add a deterministic SQL case in `tests/E2E/SqlTests.cs`. Check direct and proxied driver results and the decoded server row in `VerifyRows`. Gate version-specific queries by server support.
7. Follow the [test matrix](../../TESTING.md). Update the protocol tables, coverage inventory, examples and any affected diagrams. Report test commands and skips.
