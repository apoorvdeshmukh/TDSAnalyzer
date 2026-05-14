---
applyTo: "**/Tds/*.cs"
---

# TDS Protocol Implementation Guide for TDSAnalyzer

## Specification

The authoritative specification is **MS-TDS**: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds

For constant values and type enumerations, cross-reference with dotnet/SqlClient's `TdsEnums.cs`:
https://github.com/dotnet/SqlClient/blob/main/src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/TdsEnums.cs

## TDS Packet Structure

Every TDS packet has an 8-byte header:

```
Offset  Size  Field
0       1     Type (TdsPacketType enum: 0x01=SQLBatch, 0x03=RPC, 0x04=TabularResult, etc.)
1       1     Status (bit 0 = EOM, bit 1 = Ignore)
2       2     Length (big-endian, includes header)
4       2     SPID
6       1     PacketID
7       1     Window (unused, always 0)
```

Payload starts at offset 8 and is `Length - 8` bytes.

## Token Stream (TabularResult 0x04)

Server responses are a sequence of tokens. Each token starts with a 1-byte token type.

### Token Size Categories

| Category | Tokens | Body Size |
|----------|--------|-----------|
| Fixed 0 bytes | OFFSET (0x78) | 0 bytes (but actually 4 bytes: ushort offset + ushort id) |
| Fixed 4 bytes | RETURNSTATUS (0x79) | 4 bytes (int32 LE) |
| Fixed 12 bytes (TDS 7.2+) | DONE (0xFD), DONEPROC (0xFE), DONEINPROC (0xFF) | 12 bytes: status(2B) + curcmd(2B) + rowcount(8B) |
| ushort length-prefixed | ERROR (0xAA), INFO (0xAB), ENVCHANGE (0xE3), LOGINACK (0xAD), SSPI (0xED), FEDAUTHINFO (0xEE), SESSIONSTATE (0xE4), ORDER (0xA9), TABNAME (0xA4), COLINFO (0xA5) | 2B length + N bytes |
| Complex structure | COLMETADATA (0x81), ROW (0xD1), NBCROW (0xD2), RETURNVALUE (0xAC), FEATUREEXTACK (0xAE) | Inline fields, no simple length prefix |

### DONE Token (0xFD/0xFE/0xFF) — CRITICAL

In TDS 7.2+ (which is all modern SQL Server), DONE body is **12 bytes**, not 8:

```
Offset  Size  Field
0       2     Status (bitmask, see below)
2       2     CurCmd (current SQL command type — application-defined per MS-TDS,
              the spec assigns no names; the parser surfaces it as raw hex only)
4       8     RowCount (uint64, only valid if DONE_COUNT is set)
```

**Status flags (MS-TDS §2.2.7.5–7):**

| Value  | Name           | Meaning |
|--------|----------------|---------|
| 0x0000 | DONE_FINAL     | Implied when no other bits are set. |
| 0x0001 | DONE_MORE      | More tokens follow for the same request. |
| 0x0002 | DONE_ERROR     | An error occurred for the corresponding statement. |
| 0x0004 | DONE_INXACT    | A transaction is in progress on the connection. |
| 0x0010 | DONE_COUNT     | `RowCount` is meaningful. |
| 0x0020 | DONE_ATTN      | DONE was triggered by an attention/cancel. |
| 0x0100 | DONE_SRVERROR  | Server error (used with DONE_ERROR). |

`TdsTokenParser.DescribeDoneStatus` decodes these flags into a `|`-joined name list; unknown bits are preserved as raw hex so the output is lossless.

### ORDER Token (0xA9)

Ushort-length-prefixed. Body is a packed array of 2-byte 1-based ColNum ordinals
into the most recent COLMETADATA. `Length` is the byte count of the array, so
the number of ORDER BY columns = `Length / 2`. The token does **not** carry ASC/DESC.
The parser also looks up column names from `currentColumns` when available and
emits `OrderBy: col[N] Name, col[M] Name, …`.

### RETURNVALUE Token (0xAC)

This is NOT a simple ushort-length-prefixed token. Structure:

```
ParamOrdinal    2 bytes   (ushort LE)
ParamNameLength 1 byte    (B_VARCHAR length in characters)
ParamName       N*2 bytes (UTF-16LE, N = ParamNameLength)
Status          1 byte    (0x01 = output parameter, 0x02 = user-defined)
UserType        4 bytes   (uint32 LE)
Flags           2 bytes   (ushort LE)
TYPE_INFO       variable  (same as RPC parameter TYPE_INFO)
Value           variable  (same as RPC parameter value encoding)
```

### COLMETADATA Token (0x81)

```
ColumnCount     2 bytes   (ushort LE, 0xFFFF = no metadata)
[CekTable]      variable  (ONLY present when Column Encryption is negotiated)
Column[0..N-1]  variable  (each: UserType 4B + Flags 2B + TYPE_INFO + ColName)
```

ColName is encoded as: 1 byte length (characters) + UTF-16LE string.

## TYPE_INFO Encoding

TYPE_INFO varies by data type category:

| Category | TYPE_INFO Structure | Example Types |
|----------|-------------------|---------------|
| FIXEDLENTYPE | 1B type only | INT (0x38), BIGINT (0x7F), BIT (0x32) |
| BYTELEN_TYPE | 1B type + 1B maxlen | INTN (0x26), BITN (0x68), FLTN (0x6D), GUID (0x24) |
| USHORTLEN_TYPE | 1B type + 2B maxlen + collation(5B for char types) | NVARCHAR (0xE7), VARCHAR (0xA7), VARBINARY (0xA5) |
| LONGLEN_TYPE | 1B type + 4B maxlen (or PLP 0xFFFF for MAX) | TEXT (0x23), IMAGE (0x22), XML (0xF1) |
| PRECISION_TYPE | 1B type + 1B maxlen + 1B precision + 1B scale | DECIMALN (0x6A), NUMERICN (0x6C) |
| SCALED_TYPE | 1B type + 1B scale | TIME (0x29), DATETIME2 (0x2A), DATETIMEOFFSET (0x2B) |
| VECTOR (0xF5) | 1B type + 2B maxlen + 1B properties | SqlVector binary payload |
| JSON (0xF4) | 1B type only (no additional metadata) | PLP-encoded UTF-8 JSON value |

## Row Value Encoding

Row values follow the same pattern as TYPE_INFO but contain the actual data:

| Category | Value Encoding |
|----------|---------------|
| FIXEDLENTYPE | Fixed N bytes raw |
| BYTELEN_TYPE | 1B actual-length + data (0 = NULL) |
| USHORTLEN_TYPE | 2B actual-length + data (0xFFFF = NULL) |
| LONGLEN_TYPE/PLP | Complex: textptr + timestamp + 4B length + data (classic) or PLP chunks |
| VECTOR (0xF5) | 2B actual-length + data (SqlVector binary format) |
| JSON (0xF4) | PLP: 8B total-length (0xFFFFFFFFFFFFFFFE=unknown, 0xFFFFFFFFFFFFFFFF=NULL) + 4B chunk-length + data chunks + 0-length terminator. UTF-8 encoded. |

## SqlVector Binary Format

Used for VECTOR type (0xF5) parameters and column values:

```
Offset  Size  Field
0       1     Magic byte (0xA9)
1       1     Version (0x01)
2       2     Dimensions (uint16 LE)
4       1     Element type (0x00 = float32)
5       3     Reserved (zeros)
8       N*4   Float32 values (N = dimensions, IEEE 754 LE)
```

Total size: 8 + (dimensions × sizeof(element)) bytes.

## RPC Request (Packet Type 0x03)

RPC Request carries stored procedure calls (sp_executesql, sp_prepexec, sp_execute, etc.):

```
HeaderLength    4 bytes   (uint32 LE, total header area length including this field)
Headers         variable  (transaction descriptor, etc.)
[NameOrProcID]  variable  (see below)
OptionFlags     2 bytes   (ushort)
Parameters      variable  (sequence of RPC params until end of message)
```

Procedure identification: either a 2-byte ushort `0xFFFF` followed by a 2-byte stored proc ID (for well-known procs like sp_executesql=10, sp_prepare=11, sp_execute=12, sp_prepexec=13, sp_unprepare=15), or a US_VARCHAR procedure name.

## Feature Extension IDs

Used in Login7 (client) and FEATUREEXTACK (server):

| ID | Name |
|----|------|
| 0x01 | SESSIONRECOVERY |
| 0x02 | FEDAUTH |
| 0x04 | COLUMNENCRYPTION |
| 0x05 | GLOBALTRANSACTIONS |
| 0x08 | AZURESQLSUPPORT |
| 0x09 | DATACLASSIFICATION |
| 0x0A | UTF8SUPPORT |
| 0x0B | SQLDNSCACHING |
| 0x0D | JSONSUPPORT |
| 0x0E | VECTORSUPPORT |
| 0x0F | ENHANCEDROUTINGSUPPORT |
| 0x10 | USERAGENT |

## Common Mistakes

1. **DONE is 12 bytes, not 8** — In TDS 7.2+, rowcount is 8 bytes (uint64), making DONE body 2+2+8=12 bytes total. Reading only 8 bytes corrupts subsequent token parsing.
2. **RETURNVALUE is not length-prefixed** — It has inline fields (ParamOrdinal, ParamName, etc.) that must be parsed individually.
3. **String encoding** — All TDS strings are UTF-16LE. B_VARCHAR length is in characters (multiply by 2 for bytes). US_VARCHAR length is also in characters.
4. **Collation** — NVARCHAR/VARCHAR/CHAR TYPE_INFO includes 5 bytes of collation data after maxlength. Don't skip this.
5. **PLP sentinel** — `0xFFFFFFFFFFFFFFFE` (uint64) means "unknown total length, read chunks". `0xFFFFFFFFFFFFFFFF` means NULL.

## Keeping This File Up to Date

This file is auto-loaded when editing any file under `Tds/`. When making protocol-related changes:
- **New token type** → add to Token Size Categories table and Common Mistakes if it has a non-obvious body size.
- **New data type** → add to TYPE_INFO Encoding and Row Value Encoding tables.
- **New feature extension ID** → add to Feature Extension IDs table.
- **Wire format correction** → update the relevant section and add to Common Mistakes if the old assumption is a likely pitfall.

See also: `.github/copilot-instructions.md` § Documentation Maintenance for the full list of files to keep in sync.
