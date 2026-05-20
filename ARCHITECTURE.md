# TDSAnalyzer — Architecture & Implementation

A lightweight, zero-dependency TDS protocol inspection proxy for SQL Server. Sits between a TDS client (SSMS, SqlClient, etc.) and SQL Server, providing real-time human-readable packet analysis, per-connection logging, and binary capture files.

## Overview

```
┌─────────┐          ┌──────────────┐          ┌────────────┐
│  Client  │◄────────►│  TDSAnalyzer │◄────────►│ SQL Server │
│  (SSMS)  │  :11433  │    Proxy     │  :1433   │            │
└─────────┘          └──────┬───────┘          └────────────┘
                            │
                   ┌────────┼────────┐
                   ▼        ▼        ▼
               Console   .txt log  .tdscap
               output    (human)   (binary)
```

## Project Structure

```
TDSAnalyzer/
├── Program.cs                  # CLI entry point, argument parsing
├── Proxy/
│   ├── TcpProxy.cs             # Core proxy engine, connection management
│   ├── DumpReader.cs           # Offline .tdscap file reader
│   └── PcapReader.cs           # Offline Wireshark .pcap / .pcapng reader + TCP reassembly
├── Tds/
│   ├── TdsPacketType.cs        # TDS packet type enum + display names
│   ├── TdsPacketHeader.cs      # 8-byte TDS header parser
│   ├── TdsMessageAssembler.cs  # Multi-packet message reassembly
│   ├── TdsTokenParser.cs       # Token stream parser (DONE, ERROR, LOGIN7, etc.)
│   └── TdsColumnParser.cs      # COLMETADATA / ROW / NBCROW decoding
└── TDSAnalyzer.csproj          # .NET 8, no external dependencies
```

## CLI Interface

```
TDSAnalyzer [options]

Options:
  --listen-port <port>   Port to listen on (default: 11433)
  --server <host>        Target SQL Server hostname or IP (default: localhost)
  --server-port <port>   Target SQL Server port (default: 1433)
  --verbose, -v          Show detailed TDS token information
  --hex                  Show hex dump of each packet payload
  --dump <filepath>      Write per-connection binary dumps (e.g. capture_001.tdscap)
  --log <filepath>       Write human-readable logs. Proxy mode: per-connection files
                         (capture_001.txt). --read on .tdscap: combined file. --read
                         on .pcap/.pcapng: combined file PLUS per-connection files
                         (capture_001.txt, capture_002.txt, ...) for each TDS
                         conversation. Output is also echoed to the console.
  --read <filepath>      Read a capture file offline (.tdscap, .pcap, or .pcapng)
  --help, -h             Show help
```

## Connection Architecture

### Multi-Connection Handling

SSMS typically opens multiple simultaneous connections. Each gets isolated handling:

```
AcceptTcpClientAsync (listen loop)
  │
  ├─► Conn#001 ── HandleConnectionAsync ──┬── ForwardAsync (C→S)
  │       │                                └── ForwardAsync (S→C)
  │       ├── capture_001.tdscap (binary dump)
  │       ├── capture_001.txt   (human log)
  │       └── ConnectionLogger  (thread-safe writer)
  │
  ├─► Conn#002 ── HandleConnectionAsync ──┬── ForwardAsync (C→S)
  │       │                                └── ForwardAsync (S→C)
  │       ├── capture_002.tdscap
  │       └── capture_002.txt
  ...
```

- **Connection ID**: Auto-incrementing counter (`Interlocked.Increment`), shown as `[Conn#001]` in all output. Offline pcap/pcapng reads use the same `[Conn#NNN]` convention — IDs are assigned in the order each TCP flow first carries a **valid TDS packet** (one bidirectional flow = one `Conn#`). TCP flows on the SQL port that never produce a TDS payload (e.g. SqlClient parallel-IP race losers, port scans) are tracked internally but suppressed from the output and reported as a single summary line.
- **Per-connection dump files**: Each connection gets its own `.tdscap` binary + `.txt` human log
- **Thread safety**: `SemaphoreSlim` serializes dump writes; `ConnectionLogger` uses a per-instance lock for log/console output plus a process-wide static lock that makes each connection's multi-line packet block atomic on the console.
- **Arrival-time ordering**: When `ReadAsync` returns, the forwarding task immediately (a) timestamps the packet and (b) reserves a sequence number from `ConnectionLogger.NextSequence()` BEFORE forwarding. Output is then submitted via `ConnectionLogger.WriteOrdered`, which holds back later sequences until earlier ones arrive. The result is that the `.txt` log and console output always reflect true byte-arrival order across both C→S and S→C directions — even though the two directions run as concurrent tasks.
- **Isolation**: Each connection has its own `TcpClient` to SQL Server — server responses never cross connections

### Forwarding

The proxy forwards raw bytes immediately on `ReadAsync` with zero processing delay. TDS parsing is performed on the side via a reassembly buffer — it never blocks or delays forwarding.

1. Read whatever bytes are available from source
2. Forward immediately to destination
3. Accumulate bytes in reassembly buffer
4. Extract complete TDS packets from buffer → parse → log

## TDS Protocol Parsing

### Packet Types (0x01–0x12)

| Type | Name | Direction | Parsing |
|------|------|-----------|---------|
| 0x01 | SQL Batch | C→S | SQL text extracted and displayed |
| 0x02 | Pre-TDS7 Login | C→S | Size only |
| 0x03 | RPC Request | C→S | Full RPC parsing: procedure name, SQL text, all parameters with types and values |
| 0x04 | Tabular Result | S→C | Full token stream parsing |
| 0x06 | Attention | C→S | Cancel signal |
| 0x07 | Bulk Load | C→S | Size only |
| 0x0E | Transaction Manager | C→S | Size only |
| 0x10 | Login7 | C→S | TDS version, app name, server, user, database, FeatureExt |
| 0x11 | SSPI | C→S | Size only |
| 0x12 | PreLogin | Both | Option negotiation + TLS handshake detection |

### PreLogin Handling

PreLogin packets serve dual purposes:
1. **Option negotiation** — VERSION, ENCRYPTION, INSTOPT, THREADID, MARS, TRACEID, FEDAUTHREQUIRED, NONCEOPT
2. **TLS transport** — After initial option exchange, PreLogin wraps TLS records (detected by first byte `0x14`–`0x17`)

TLS records are decoded with content type (Handshake, ChangeCipherSpec, Alert, ApplicationData), TLS version, and handshake message type (ClientHello, ServerHello, Certificate, etc.).

### Login7 Parsing

The Login7 fixed header (94 bytes) is decoded for:
- TDS version (7.1, 7.2, 7.3A, 7.3B, 7.4)
- Packet size, Client PID
- Variable fields: HostName, UserName, AppName, ServerName, ClientInterface, Language, Database
- Authentication mode (Integrated/SSPI detection)
- **FeatureExt list** — parsed with the same feature ID mapping as FEATUREEXTACK

### Token Stream (Tabular Result)

Tabular Result packets contain a token stream. The parser handles multi-packet messages via `TdsMessageAssembler` — buffering payloads until the EOM (End of Message) flag, then parsing the complete token stream.

#### Supported Tokens

| Token | Byte | Description |
|-------|------|-------------|
| COLMETADATA | 0x81 | Column definitions — triggers result set tracking |
| ROW | 0xD1 | Data row — values decoded per column type |
| NBCROW | 0xD2 | Null-bitmap compressed row |
| DONE | 0xFD | Batch complete — flushes pending result set table |
| DONEPROC | 0xFE | Stored procedure complete |
| DONEINPROC | 0xFF | Statement within procedure complete |
| ENVCHANGE | 0xE3 | Environment change (database, language, packet size, transaction, etc.) |
| ERROR | 0xAA | Error message with number, severity, state, message text |
| INFO | 0xAB | Informational message |
| LOGINACK | 0xAD | Login acknowledgement with TDS version and server name |
| FEATUREEXTACK | 0xAE | Feature extension acknowledgement |
| ORDER | 0xA9 | Column ordering |
| RETURNSTATUS | 0x79 | Stored procedure return value |
| RETURNVALUE | 0xAC | Output parameter value |
| SSPI | 0xED | SSPI authentication data |
| FEDAUTHINFO | 0xEE | Federated auth info |
| SESSIONSTATE | 0xE4 | Session state |
| OFFSET | 0x78 | Offset token |
| DATACLASSIFICATION | 0xA3 | Data classification |
| COLINFO | 0xA5 | Column info |
| TABNAME | 0xA4 | Table name |
| ALTMETADATA | 0x88 | Alternate metadata |
| ALTROW | 0xD3 | Alternate row |

### Feature Extension IDs

Used in both Login7 (C→S) and FEATUREEXTACK (S→C):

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

*Values sourced from [dotnet/SqlClient TdsEnums.cs](https://github.com/dotnet/SqlClient/blob/main/src/Microsoft.Data.SqlClient/src/Microsoft/Data/SqlClient/TdsEnums.cs). IDs 0x03, 0x06, 0x07, 0x0C are reserved.*

### Result Set Display

COLMETADATA + ROW tokens are accumulated and displayed as formatted ASCII tables:

```
  ┌──────────┬────────────┬──────────┐
  │ Id       │ Name       │ Value    │
  ├──────────┼────────────┼──────────┤
  │ 1        │ alpha      │ 100      │
  │ 2        │ beta       │ 200      │
  └──────────┴────────────┴──────────┘
```

#### Supported SQL Data Types

| Category | Types |
|----------|-------|
| Fixed-length | `TINYINT`, `SMALLINT`, `INT`, `BIGINT`, `BIT`, `REAL`, `FLOAT`, `MONEY`, `SMALLMONEY`, `DATETIME`, `SMALLDATETIME` |
| Nullable (N-byte) | `INTN`, `BITN`, `FLTN`, `MONEYN`, `DATETIMEN`, `UNIQUEIDENTIFIER`, `DECIMALN`, `NUMERICN` |
| Date/Time | `DATE`, `TIME`, `DATETIME2`, `DATETIMEOFFSET` |
| String (USHORT len) | `VARCHAR`, `NVARCHAR`, `CHAR`, `NCHAR` |
| Binary (USHORT len) | `VARBINARY`, `BINARY` |
| Vector | `VECTOR` (0xF5) — decoded as float arrays `[0.1, 0.2, ...]` |
| JSON | `JSON` (0xF4) — PLP-encoded UTF-8, displayed as raw JSON string |
| Large/PLP | `TEXT`, `NTEXT`, `IMAGE`, `XML`, `UDT`, `SQL_VARIANT` |

#### CekTable Handling (Always Encrypted)

When clients negotiate Column Encryption (e.g., SSMS), COLMETADATA includes a CekTable (Column Encryption Key table) between the column count and the first column definition. The parser uses a two-pass approach:
1. Try parsing columns directly (no CekTable)
2. If column type bytes are unrecognized → retry after skipping the CekTable structure

## Binary Dump Format (.tdscap)

Each entry in a `.tdscap` file:

```
┌─────────────────┬───────────┬──────────────┬──────────────┐
│ Timestamp       │ Direction │ Length       │ Raw Data     │
│ 8 bytes (BE)    │ 1 byte    │ 4 bytes (BE) │ N bytes      │
│ Unix ms         │ 0=C→S     │              │              │
│                 │ 1=S→C     │              │              │
└─────────────────┴───────────┴──────────────┴──────────────┘
```

- **Timestamp**: Unix milliseconds, big-endian
- **Direction**: `0x00` = Client→Server, `0x01` = Server→Client
- **Length**: Payload byte count, big-endian
- **Raw Data**: Unmodified TDS packet bytes (including 8-byte TDS header)

Files can be read offline with `--read capture_001.tdscap`.

## Key Design Decisions

1. **Zero dependencies** — No NuGet packages. Pure .NET 8 runtime only. Simplifies deployment and auditing.

2. **Per-connection isolation** — Each TCP connection gets its own dump file, log file, assembler state, and server connection. No shared mutable state between connections.

3. **Parse-on-the-side** — Forwarding is never delayed by parsing. The reassembly buffer operates independently.

4. **Graceful TLS handling** — After TLS negotiation, Login7 is encrypted. The proxy detects TLS ApplicationData (`0x17`) and logs it clearly rather than showing parse errors.

5. **Best-effort token parsing** — Unknown tokens are logged with their byte value but don't crash the parser. The token stream parser advances past unrecognized tokens where possible.

## Example Output

```
[2026-04-20 21:43:10.053] [Conn#001] CLIENT --> SERVER | Type: PreLogin (0x12) | Status: EOM | Length: 94
  [Conn#001]   PreLogin: VERSION (0x00) | Offset: 36 | Length: 6 — 7.0.0 (Build 0)
  [Conn#001]   PreLogin: ENCRYPTION (0x01) | Offset: 42 | Length: 1 — ENCRYPT_OFF
  [Conn#001]   PreLogin: MARS (0x04) | Offset: 48 | Length: 1 — Off

[2026-04-20 21:43:10.061] [Conn#001] CLIENT --> SERVER | Type: PreLogin (0x12) | Status: EOM | Length: 444
  [Conn#001]   TLS: Handshake (ClientHello) | TLS 1.0 | 431 bytes

[2026-04-20 21:43:10.087] [Conn#001] CLIENT --> SERVER | TLS ApplicationData (encrypted Login7/SSPI) — 770 bytes

[2026-04-20 21:43:10.100] [Conn#001] SERVER --> CLIENT | Type: Tabular Result (0x04) | Status: EOM | Length: 495
  [Conn#001]   Token: LOGINACK (0xAD) | Interface: SQL | TDSVersion: 0x74000004 | Server: Microsoft SQL Server
  [Conn#001]   Token: FEATUREEXTACK (0xAE) — feature extension acknowledgement
  [Conn#001]     Feature: SESSIONRECOVERY (0x01) | DataLength: 46
  [Conn#001]     Feature: COLUMNENCRYPTION (0x04) | DataLength: 1
  [Conn#001]     Feature: UTF8SUPPORT (0x0A) | DataLength: 1

[2026-04-20 21:43:10.126] [Conn#001] CLIENT --> SERVER | Type: SQL Batch (0x01) | Status: EOM | Length: 136
  [Conn#001]   SQL: SELECT VectorData FROM [VectorTestTable]

[2026-04-20 21:43:10.127] [Conn#001] SERVER --> CLIENT | Type: Tabular Result (0x04) | Status: EOM | Length: 407
  [Conn#001]   Token: COLMETADATA (0x81) — 1 column(s):
  [Conn#001]   ┌──────────────┐
  [Conn#001]   │ VectorData   │
  [Conn#001]   ├──────────────┤
  [Conn#001]   │ [1.0,2.0]    │
  [Conn#001]   │ [3.0,4.0]    │
  [Conn#001]   └──────────────┘
  [Conn#001]   Token: DONE (0xFD) | Status: 0x0000 | CurCmd: 0x00C1 | RowCount: 2
```

## Limitations

- **Encrypted connections**: After TLS handshake, Login7 and subsequent packets encrypted within the TLS tunnel cannot be parsed. The proxy logs these as "TLS ApplicationData".
- **TDS over TLS**: The proxy only works when the SQL Server connection is unencrypted or during the initial PreLogin/TLS negotiation phase. Once full TLS is established, only packet-level metadata (type, length, direction) is visible.
- **Bulk Load**: Bulk insert payloads are logged with size only.
