---
description: "Add support for a new TDS data type in TDSAnalyzer"
---

# Add New TDS Data Type

Add support for parsing a new SQL Server data type in the TDS protocol analyzer.

## Steps

1. **Identify the type byte and category** — Look up the type in [MS-TDS 2.2.5.4 Data Type Definitions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/859eb3d2-80d3-40f6-999d-b5f8152067c6) or [dotnet/SqlClient TdsEnums.cs](https://github.com/dotnet/SqlClient/blob/main/src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/TdsEnums.cs). Determine: type byte value, TYPE_INFO structure (FIXEDLEN, BYTELEN, USHORTLEN, LONGLEN, or custom), and row value encoding.

2. **Add constant to `TdsDataType` enum** in `Tds/TdsColumnParser.cs` with the hex byte value and a comment naming the type.

3. Add TYPE_INFO to TdsColumnParser.TryTypeInfo. Add SQL declaration formatting to ColumnInfo.SqlType.
4. Implement one scalar decoder in ReadValues or WireValue. Cover ROW, NBCROW, RPC and RETURNVALUE where legal. Keep null, empty and literal NULL distinct. Test a following field and fragmented data.
5. Add typed assertions and a renderer test to tests/Unit. Extend SqlValue independently of the product parser. Never paste encoded packets. Add a driver case to tests/E2E when the encoding depends on negotiation.
6. Run the offline tests, document integration results and update TESTING.md and the protocol instructions.
