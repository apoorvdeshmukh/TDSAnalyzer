---
description: "Diagnose and fix a TDS parser bug where tokens are misread or 0x00 (unrecognized) appears"
---

# Fix TDS Parser Bug

Diagnose and fix token parsing issues in TDSAnalyzer, typically manifesting as `Token: 0x00 (unrecognized)` or garbled output.

## Diagnosis Steps

1. **Capture binary data** — Run with `--dump capture` to get `.tdscap` files with raw bytes.

2. **Identify the failing offset** — Look at the `.txt` log for the last successfully parsed token before the error. Note the token type, then find it in the `.tdscap` binary.

3. **Read the raw bytes** — Starting from the last good token, manually trace through the binary according to MS-TDS spec to see where the parser diverges from reality.

4. **Check common root causes**:
   - **Wrong body size**: Most common. Example: DONE token is 12 bytes in TDS 7.2+ but old code reads 8, leaving 4 bytes that corrupt the next token read.
   - **Wrong length encoding**: Some tokens use ushort length prefix, others have inline fixed fields. RETURNVALUE (0xAC) is NOT length-prefixed despite appearing between length-prefixed tokens; its value is decoded by the shared `TryReadTypedValue`, so a type bug there desyncs the rest of the stream (typically `Token: 0xD0 (unrecognized)`).
   - **Missing TYPE_INFO fields**: Forgetting collation (5 bytes) after NVARCHAR/VARCHAR/CHAR maxlength (binary/varbinary have none), or precision+scale for DECIMAL/NUMERIC.
   - **Wrong unit in TYPE_INFO**: VECTOR maxlen is bytes (8 + dims × elementSize), not dimensions.
   - **PLP vs classic encoding**: `maxlength == 0xFFFF` for USHORTLEN types means PLP encoding, not a 65535-byte value.
   - **CekTable in COLMETADATA**: Always Encrypted adds a CekTable block between column count and first column definition.

## Key References

- [MS-TDS specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds)
- [dotnet/SqlClient TdsEnums.cs](https://github.com/dotnet/SqlClient/blob/main/src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/TdsEnums.cs) — authoritative constants
- [dotnet/SqlClient TdsParser.cs](https://github.com/dotnet/SqlClient/blob/main/src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/TdsParser.cs) — reference implementation

## Fix Pattern

```csharp
// Always bounds-check before reading
if (pos + requiredBytes > end) yield break;

// Read the correct number of bytes per the spec
// Use BinaryPrimitives for endian-aware reads
ushort value = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos));
pos += 2;
```

## Validation

After fixing, re-run with `--verbose --dump capture --log capture` and verify:
- No `0x00 (unrecognized)` tokens in the output
- Token sequence matches expected server behavior (COLMETADATA → ROW* → DONE)
- All parameters and values display correctly

Before editing, reduce the issue to a typed builder case in tests/Unit without packet hex. Verify token offsets and a following sentinel. Test all byte splits for framing issues. Check SID and direction for MARS. Run dotnet test tests/Unit and the opt-in E2E suite when SQL Server interaction matters. Follow TESTING.md. Never commit real dumps or authentication.
