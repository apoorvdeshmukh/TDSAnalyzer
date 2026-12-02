---
description: "Add support for a new TDS data type in TDSAnalyzer"
---

# Add New TDS Data Type

Add support for parsing a new SQL Server data type in the TDS protocol analyzer.

## Steps

1. **Identify the type byte and category** — Look up the type in [MS-TDS 2.2.5.4 Data Type Definitions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/859eb3d2-80d3-40f6-999d-b5f8152067c6) or [dotnet/SqlClient TdsEnums.cs](https://github.com/dotnet/SqlClient/blob/main/src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/TdsEnums.cs). Determine: type byte value, TYPE_INFO structure (FIXEDLEN, BYTELEN, USHORTLEN, LONGLEN, or custom), and row value encoding.

2. **Add constant to `TdsDataType` enum** in `Tds/TdsColumnParser.cs` with the hex byte value and a comment naming the type.

3. **Add COLMETADATA parsing** in `TdsColumnParser.TryParseColumns()` — add a `case` for the new type byte that reads TYPE_INFO fields (maxlength, precision, scale, collation as appropriate) and sets `typeName`.

4. **Add ROW value reading** in `TdsColumnParser.ReadRow()` — add a `case` that reads the actual row value (respecting the type's encoding: fixed bytes, 1-byte length prefix, 2-byte length prefix, PLP, etc.) and converts to a display string.

5. **Add NBCROW value reading** in `TdsColumnParser.ReadNbcRow()` — same as ROW but skips NULL columns (already handled by the null bitmap). The non-null reading logic should match the ROW case.

6. **Add RPC parameter / RETURNVALUE parsing** in `TdsTokenParser.TryReadTypedValue()` (called by `TryReadRpcParam()` and by the RETURNVALUE token) — add a `case` that reads the TYPE_INFO for this type and then reads the value from the wire. Name the type the same way `TryParseColumns()` does.

7. **Test** — Run the proxy against a SQL Server that uses this type. Verify both RPC parameters (sp_executesql/sp_prepexec with the type as a parameter) and result set columns (SELECT returning the type) decode correctly. Use `--verbose --dump capture --log capture` flags.

## Checklist

- [ ] `TdsDataType` enum entry added
- [ ] `TryParseColumns()` case added (COLMETADATA)
- [ ] `ReadRow()` case added
- [ ] `ReadNbcRow()` case added
- [ ] `TryReadTypedValue()` case added (RPC params + RETURNVALUE)
- [ ] Bounds checking (`if (pos + N > end)`) before every read
- [ ] Display value is human-readable (not raw hex unless binary type)
- [ ] Tested with real SQL Server traffic
