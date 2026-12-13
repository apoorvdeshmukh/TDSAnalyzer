---
applyTo: "**/Tds/*.cs"
---

# TDS Protocol Implementation Guide for TDSAnalyzer

## Specification

Use [MS-TDS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/) for protocol definitions. Compare driver behavior with [SqlClient](https://github.com/dotnet/SqlClient) and [mssql-jdbc](https://github.com/microsoft/mssql-jdbc). This guide focuses on the modern layouts used in TDSAnalyzer. See [test coverage](../../TESTING.md#current-token-inventory) for what is verified.

## TDS Packet Structure

Every TDS packet has an 8-byte header:

```
Offset  Size  Field
0       1     Type (TdsPacketType enum: 0x01=SQLBatch, 0x03=RPC, 0x04=TabularResult, etc.)
1       1     Status (EOM 0x01, IGNORE 0x02, RESETCONNECTION 0x08, RESETCONNECTIONSKIPTRAN 0x10)
2       2     Length (big-endian, includes header)
4       2     SPID (big-endian)
6       1     PacketID
7       1     Window (unused, always 0)
```

Payload starts at offset 8 and is `Length - 8` bytes.

## Token Stream (TabularResult 0x04)

A result token starts with a one-byte type. A server PRELOGIN reply and wrapped TLS handshake can also use packet type `0x04`. `TdsMessageAssembler` checks the payload before selecting `ParsePreLogin` or `ParseTabularResult`. Assemble to EOM before interpreting token offsets.

### Token Size Categories

| Category | Tokens | Body Size |
|----------|--------|-----------|
| Fixed 4 bytes | OFFSET (0x78) | Two USHORT fields |
| Fixed 4 bytes | RETURNSTATUS (0x79) | 4 bytes (int32 LE) |
| Fixed 12 bytes (TDS 7.2+) | DONE (0xFD), DONEPROC (0xFE), DONEINPROC (0xFF) | 12 bytes: status(2B) + curcmd(2B) + rowcount(8B) |
| ushort length-prefixed | ERROR (0xAA), INFO (0xAB), ENVCHANGE (0xE3), LOGINACK (0xAD), SSPI (0xED), ORDER (0xA9), TABNAME (0xA4), COLINFO (0xA5) | 2B length + N bytes |
| uint length-prefixed | SESSIONSTATE (0xE4), FEDAUTHINFO (0xEE) | 4B length + N bytes |
| Nested result structures | ALTMETADATA (0x88), ALTROW (0xD3), DATACLASSIFICATION (0xA3) | `MetadataReader` reads alternate metadata and classification. ALTROW refers to an alternate ID |
| Nested RPC structure | TVP_ROW | Inside a table-valued parameter. See `MetadataReader.Table` |
| Complex structure | COLMETADATA (0x81), ROW (0xD1), NBCROW (0xD2), RETURNVALUE (0xAC), FEATUREEXTACK (0xAE) | Inline fields, no simple length prefix |

### DONE family (0xFD/0xFE/0xFF)

Use LOGINACK to select the width. The body has 12 bytes for TDS 7.2 and later. For 7.0 and 7.1 the count occupies four bytes, making an eight-byte body. Without LOGINACK the decoder assumes modern width and reports ambiguous cases when detected. The following offsets are relative to the modern body.

```
Offset  Size  Field
0       2     Status (bitmask, see below)
2       2     CurCmd (current SQL command type — application-defined per MS-TDS,
              the spec assigns no names; the parser surfaces it as raw hex only)
4       8     RowCount (uint64, only valid if DONE_COUNT is set)
```

**Status flags (MS-TDS §2.2.7.6–8):**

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

Read the modern inline fields in order. The first two bytes hold the ordinal.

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

`TdsTokenParser` decodes TYPE_INFO + Value with `TryReadTypedValue` — the same reader RPC parameters use — and prints `Type:` and `Value:`. Read it on a local cursor; if the type is unsupported the stream stops (the next token boundary is unknown).

### COLMETADATA Token (0x81)

```
ColumnCount     2 bytes   (ushort LE, 0xFFFF = no metadata)
[CekTable]      variable  (ONLY present when Column Encryption is negotiated)
Column[0..N-1]  variable  (each: UserType 4B + Flags 2B + TYPE_INFO + ColName)
```

ColName has a one-byte character count followed by UTF-16LE text. LOGINACK sets the TDS version and initializes CEK state. FEATUREEXTACK supplies column encryption and classification features. Only retry an alternate CEK layout when negotiation is missing. Classification parsing requires version 1 or 2. The analyzer does not decrypt Always Encrypted values.

## TYPE_INFO Encoding

TYPE_INFO varies by data type category:

| Category | TYPE_INFO Structure | Example Types |
|----------|-------------------|---------------|
| FIXEDLENTYPE | 1B type only | INT (0x38), BIGINT (0x7F), BIT (0x32) |
| BYTELEN_TYPE | 1B type + 1B maxlen | INTN (0x26), BITN (0x68), FLTN (0x6D), GUID (0x24) |
| USHORTLEN_TYPE | 1B type + 2B maxlen + collation(5B, char types only) | with collation: NVARCHAR (0xE7), VARCHAR (0xA7), CHAR (0xAF); without: VARBINARY (0xA5), BINARY (0xAD) |
| Legacy LOB columns | Type + 4B maxlen + collation for TEXT/NTEXT + multipart table name | TEXT (0x23), NTEXT (0x63), IMAGE (0x22) |
| SQL_VARIANT | Type + 4B maxlen | SQL_VARIANT (0x62) |
| XML | Type + schema-present byte, then database, owner and collection names when present | XML (0xF1) |
| CLR UDT | Type + 2B maxlen + database, schema, type and assembly names | UDT (0xF0) |
| DATE | Type only | DATE (0x28) |
| PRECISION_TYPE | 1B type + 1B maxlen + 1B precision + 1B scale | DECIMALN (0x6A), NUMERICN (0x6C) |
| SCALED_TYPE | 1B type + 1B scale | TIME (0x29), DATETIME2 (0x2A), DATETIMEOFFSET (0x2B) |
| VECTOR (0xF5) | 1B type + 2B maxlen (**bytes** = 8 + dims × elementSize) + 1B element type (0x00 float32, 0x01 float16) | SqlVector binary payload |
| JSON (0xF4) | 1B type only (no additional metadata) | PLP-encoded UTF-8 JSON value |

## Row Value Encoding

Use metadata to select the value encoding. NBCROW starts with a null bitmap of one bit per column, least significant bit first. Skip all value bytes for marked columns. In ROW, read nulls according to the type.

| Category | Value Encoding |
|----------|---------------|
| FIXEDLENTYPE | Fixed N bytes raw |
| Nullable scalars, decimals and modern date/time types | 1B actual length + data. Zero means NULL |
| Ordinary character and binary types | 2B actual length + data. `0xFFFF` means NULL |
| Legacy LOB columns | 1B text pointer length (zero means NULL), pointer, 8B timestamp, 4B data length and data |
| SQL_VARIANT | 4B length (zero means NULL), base type, property byte count, properties and value |
| MAX, XML, JSON and UDT | Partially length-prefixed (PLP) data. Native JSON uses UTF-8. The decoder displays UDT bytes as hex |
| VECTOR (0xF5) | 2B actual length (`0xFFFF` means NULL with no header) and vector payload |

For MAX types, `0xFFFF` in TYPE_INFO selects PLP. A PLP value starts with an eight-byte total length. `0xFFFFFFFFFFFFFFFF` means NULL and ends the value immediately. `0xFFFFFFFFFFFFFFFE` means unknown total length. Otherwise the field gives the total data bytes. Consume each four-byte chunk length and its data through the zero-length terminator, even when the total is zero. Combine chunks before decoding text because a character can span chunks.

## SqlVector Binary Format

Used for VECTOR type (0xF5) parameters and column values:

```
Offset  Size  Field
0       1     Magic byte (0xA9)
1       1     Version (0x01)
2       2     Dimensions (uint16 LE)
4       1     Element type (0x00 = float32, 0x01 = float16)
5       3     Reserved (zeros)
8       N*S   Elements (N = dimensions, S = 4 for float32 / 2 for float16, IEEE 754 LE)
```

Total size: 8 + (dimensions × elementSize) bytes. This is also the TYPE_INFO `maxlen`, so dimensions = (maxlen − 8) / elementSize (`TdsColumnParser.FormatVectorType`). Display names: `vector(N)` (float32), `vector(N, float16)`. Unknown element types fall back to hex.

## RPC Request (Packet Type 0x03)

RPC Request carries stored procedure calls (sp_executesql, sp_prepexec, sp_execute, etc.):

```
HeaderLength    4 bytes   (uint32 LE, total header area length including this field)
Headers         variable  (transaction descriptor, etc.)
[NameOrProcID]  variable  (see below)
OptionFlags     2 bytes   (ushort)
Parameters      variable  (respect 0xFF batch and 0xFE NoExec boundaries for modern RPCs)
```

Procedure identification uses either `0xFFFF` followed by a two-byte stored procedure ID or a US_VARCHAR name. Examples include sp_executesql (10), sp_prepare (11), sp_execute (12), sp_prepexec (13) and sp_unprepare (15). Validate the full ALL_HEADERS structure before skipping it.

Preserve a leading `@` on a parameter name. `TryReadTypedValue` uses `TryTypeInfo` and `ReadRow` for shared scalars. It dispatches TVPs to `MetadataReader.Table` and stops on classic TEXT, NTEXT or IMAGE parameter layouts that differ from rows.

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

## Decoder invariants

- SMP has a 16-byte outer header. Read the little-endian SID at +2 and length at +4. Preserve independent assembly across directions and SIDs. `FrameWriter` can split a frame across writes but never combines adjacent frames in one TLS write.
- Interpret decimal magnitudes as unsigned little-endian integers. Use the actual length, apply the sign and preserve the declared scale. `WireValue.Decimal` handles values exceeding .NET decimal precision.
- DATETIMEOFFSET stores UTC clock fields. Apply the signed offset before rendering.
- LOGINACK uses a length-prefixed program name. Trim any trailing NULs for display and locate the four version bytes using the original length.
- Use collation for VARCHAR and CHAR. Use UTF-16LE for Unicode values. B_VARCHAR and US_VARCHAR lengths count UTF-16 code units. Binary and varbinary have no collation.
- Bulk Load (`0x07`) can span packets. `ParseBulkLoad` reuses `ParseTabularResult` for assembled messages up to 4 MiB. Above that limit only the size is reported. Drivers can send a JSON value as VARCHAR(MAX). Use the actual TYPE_INFO.

## Encryption Negotiation (PreLogin `ENCRYPTION`, token 0x01)

The server's PreLogin response value (`& 0x03`) decides what TLS covers; `TdsTokenParser.TryGetPreLoginEncryption` extracts it.

| Value | Name | TLS coverage |
|-------|------|--------------|
| 0x00 | ENCRYPT_OFF | Login7 only; the rest of the session is plaintext |
| 0x01 | ENCRYPT_ON | Whole session |
| 0x02 | ENCRYPT_NOT_SUP | None |
| 0x03 | ENCRYPT_REQ | Whole session |

- TDS 7.x wraps handshake records in TDS packets. The proxy uses `0x12` toward SQL Server and the server's observed PRELOGIN response type toward the client. After the handshake, TLS records travel directly on the socket.
- TDS 8.0 strict starts with a TLS ClientHello and ALPN `tds/8.0`. PRELOGIN travels inside TLS.
- Without interception, `TraceDecoder` reports raw TLS records as opaque. For login-only encryption, plaintext resumes after LOGIN7. With `--tls`, follow the [TLS lifecycle](../../ARCHITECTURE.md#tls-lifecycle).

## Keeping This File Up to Date

When protocol behavior changes, update the relevant size, type and feature tables and the [test inventory](../../TESTING.md#current-token-inventory). Review the [documentation checklist](../copilot-instructions.md#documentation-maintenance).

Keep independent wire encoders in tests/Unit/SqlValue.cs and TdsMessageBuilder.cs. Express test inputs as SQL values or named tokens. Confirm driver-dependent behavior with read-only SQL in tests/E2E. Never commit packet captures or encoded packet strings.
