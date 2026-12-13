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
| Fixed 4 bytes | OFFSET (0x78) | Two USHORT fields |
| Fixed 4 bytes | RETURNSTATUS (0x79) | 4 bytes (int32 LE) |
| Fixed 12 bytes (TDS 7.2+) | DONE (0xFD), DONEPROC (0xFE), DONEINPROC (0xFF) | 12 bytes: status(2B) + curcmd(2B) + rowcount(8B) |
| ushort length-prefixed | ERROR (0xAA), INFO (0xAB), ENVCHANGE (0xE3), LOGINACK (0xAD), SSPI (0xED), ORDER (0xA9), TABNAME (0xA4), COLINFO (0xA5) | 2B length + N bytes |
| uint length-prefixed | SESSIONSTATE (0xE4), FEDAUTHINFO (0xEE) | 4B length + N bytes |
| Nested | ALTMETADATA, ALTROW, DATACLASSIFICATION and TVP_ROW | See MetadataReader and TESTING.md |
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

`TdsTokenParser` decodes TYPE_INFO + Value with `TryReadTypedValue` — the same reader RPC parameters use — and prints `Type:` and `Value:`. Read it on a local cursor; if the type is unsupported the stream stops (the next token boundary is unknown).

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
| USHORTLEN_TYPE | 1B type + 2B maxlen + collation(5B, char types only) | with collation: NVARCHAR (0xE7), VARCHAR (0xA7), CHAR (0xAF); without: VARBINARY (0xA5), BINARY (0xAD) |
| LONGLEN_TYPE | 1B type + 4B maxlen (or PLP 0xFFFF for MAX) | TEXT (0x23), IMAGE (0x22), XML (0xF1) |
| PRECISION_TYPE | 1B type + 1B maxlen + 1B precision + 1B scale | DECIMALN (0x6A), NUMERICN (0x6C) |
| SCALED_TYPE | 1B type + 1B scale | TIME (0x29), DATETIME2 (0x2A), DATETIMEOFFSET (0x2B) |
| VECTOR (0xF5) | 1B type + 2B maxlen (**bytes** = 8 + dims × elementSize) + 1B element type (0x00 float32, 0x01 float16) | SqlVector binary payload |
| JSON (0xF4) | 1B type only (no additional metadata) | PLP-encoded UTF-8 JSON value |

## Row Value Encoding

Row values follow the same pattern as TYPE_INFO but contain the actual data:

| Category | Value Encoding |
|----------|---------------|
| FIXEDLENTYPE | Fixed N bytes raw |
| BYTELEN_TYPE | 1B actual-length + data (0 = NULL) |
| USHORTLEN_TYPE | 2B actual-length + data (0xFFFF = NULL) |
| LONGLEN_TYPE/PLP | Complex: textptr + timestamp + 4B length + data (classic) or PLP chunks |
| VECTOR (0xF5) | 2B actual-length (0xFFFF = NULL, no header) + data (SqlVector binary format) |
| JSON (0xF4) | PLP: 8B total-length (0xFFFFFFFFFFFFFFFE=unknown, 0xFFFFFFFFFFFFFFFF=NULL) + 4B chunk-length + data chunks + 0-length terminator. UTF-8 encoded. |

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

- SMP has a 16-byte outer header with little-endian length at +4. Do not apply TDS length rules to SMP.
- Decode numeric magnitudes as unsigned little-endian integers, apply sign and preserve scale up to 38.
- datetimeoffset stores UTC clock fields. Convert the instant to the signed offset before rendering.
- A clear DONE_COUNT flag makes the count unavailable. Get width from LOGINACK.
- Read through the zero-length PLP terminator for empty and unknown-size values.


1. **DONE is 12 bytes, not 8** — In TDS 7.2+, rowcount is 8 bytes (uint64), making DONE body 2+2+8=12 bytes total. Reading only 8 bytes corrupts subsequent token parsing.
2. **RETURNVALUE is not length-prefixed** — It has inline fields (ParamOrdinal, ParamName, etc.) that must be parsed individually. Treating the leading 2 bytes as a token length silently skips a tiny `ParamOrdinal` value (usually 0) and then reads the next byte (`ParamName` length, usually 0) as a bogus token type.
3. **Server PreLogin response uses Type=0x04 (TabularResult)** — Per MS-TDS §2.2.4.2 the server's reply to the client PreLogin packet is delivered in a Tabular Result packet, but its payload is a PreLogin option list, not a token stream. Routing by header `Type` alone yields a bogus `Token: 0x00 (unrecognized)`. The assembler must detect this by content (payload first byte 0x00–0x07 = PreLogin option, 0x14–0x17 = TLS record) and dispatch to `ParsePreLogin`.
4. **TLS Finished is encrypted** — Once a side sends `ChangeCipherSpec (0x14)`, every subsequent Handshake (0x16) record on that side is ciphertext. Do not decode the byte at offset 5 as a handshake message type; report it as "(encrypted, likely Finished)".
5. **LOGINACK ProgName is fixed-width with trailing NULs** — The wire encoding pads the server program name with `\0` characters and a server build version (Major/Minor/BuildHi/BuildLo) follows immediately after. Use `.TrimEnd('\0')` and read the 4 trailing bytes.
6. **String encoding** — Use collation for varchar and char, UTF-8 for native JSON and UTF-16LE for Unicode strings. B_VARCHAR length is in characters (multiply by 2 for bytes). US_VARCHAR length is also in characters.
7. **Collation** — NVARCHAR/VARCHAR/CHAR TYPE_INFO includes 5 bytes of collation data after maxlength. Don't skip this.
8. **PLP sentinel** — `0xFFFFFFFFFFFFFFFE` (uint64) means "unknown total length, read chunks". `0xFFFFFFFFFFFFFFFF` means NULL.
9. **One TDS packet per TLS record (`--tls`)** — SQL Server puts exactly one TDS packet in each TLS record and SNI-based clients (System.Data.SqlClient) drop the connection on a record that holds more. When forwarding decrypted bytes to an `SslStream`, write one TDS packet per `Write` (`FrameWriter.WriteAsync`).
10. **Vector `maxlen` is bytes, not dimensions** — `F5 14 00 00` is `vector(3)`, not `vector(20)`. The byte after maxlen is the element type (0x00 float32, 0x01 float16), not flags. NULL vectors have no 8-byte header, so TYPE_INFO is the only source of dimensions.
11. **`0xA5` varbinary / `0xAD` binary / `0xAF` char** — Only char types (`0xA7`, `0xAF`) carry the 5-byte collation. Swapping `0xAD`/`0xAF` (or omitting `0xA5`) mis-decodes RPC params and desyncs RETURNVALUE for OUTPUT params: the collation bytes surface as `Token: 0xD0 (unrecognized)`.
12. **Bulk Load (0x07) spans packets** — It is a COLMETADATA + ROW/NBCROW + DONE stream like a result set. Reassemble to EOM, then reuse `ParseTabularResult`; past 4 MB (`MaxBulkLoadDecodeBytes`) log size only. `SqlBulkCopy` sends `json` columns as `varchar(max)` (PLP `0xA7`), not `0xF4`.

## Encryption Negotiation (PreLogin `ENCRYPTION`, token 0x01)

The server's PreLogin response value (`& 0x03`) decides what TLS covers; `TdsTokenParser.TryGetPreLoginEncryption` extracts it.

| Value | Name | TLS coverage |
|-------|------|--------------|
| 0x00 | ENCRYPT_OFF | Login7 only; the rest of the session is plaintext |
| 0x01 | ENCRYPT_ON | Whole session |
| 0x02 | ENCRYPT_NOT_SUP | None |
| 0x03 | ENCRYPT_REQ | Whole session |

- TDS 7.x: the TLS handshake records are wrapped in TDS packets (client→server type `0x12` PreLogin, server→client in the same type the server used for its PreLogin response, `0x04`). After the handshake, TLS records flow directly on the socket (no TDS framing around them).
- TDS 8.0 (strict, `Encrypt=Strict`): the client sends a TLS ClientHello (`0x16`) as its first byte, ALPN is `tds/8.0`, and all TDS (including PreLogin) is inside TLS.

## Keeping This File Up to Date

This file is auto-loaded when editing any file under `Tds/`. When making protocol-related changes:
- **New token type** → add to Token Size Categories table and Common Mistakes if it has a non-obvious body size.
- **New data type** → add to TYPE_INFO Encoding and Row Value Encoding tables.
- **New feature extension ID** → add to Feature Extension IDs table.
- **Wire format correction** → update the relevant section and add to Common Mistakes if the old assumption is a likely pitfall.

See also: `.github/copilot-instructions.md` § Documentation Maintenance for the full list of files to keep in sync.

Keep independent wire encoders in tests/Unit/SqlValue.cs and TdsMessageBuilder.cs. Express test inputs as SQL values or named tokens. Confirm driver-dependent behavior with read-only SQL in tests/E2E. Never commit packet captures or encoded packet strings.
