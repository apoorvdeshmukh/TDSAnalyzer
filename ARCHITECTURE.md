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
│   ├── TcpProxy.cs             # Core proxy engine, connection management, TLS interception flow
│   ├── TlsSupport.cs           # Proxy certificate generation/loading, SQL Server cert pinning
│   ├── TdsHandshakeStream.cs   # Wraps TLS handshake records in TDS packets (TDS 7.x)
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
  --tls                  Intercept TLS (proxy mode only)
  --tls-cert <file>      Certificate presented to clients: PKCS#12 (.pfx/.p12) with
                         private key, or PEM (key in the same file or via --tls-key)
                         (default: generated self-signed certificate)
  --tls-key <file>       PEM private key for a PEM --tls-cert
  --tls-cert-password <password>
                         Password for the --tls-cert PKCS#12 file, an encrypted PEM key
                         or a .pfx/.p12 --tls-export-cert
                         (or env var TDSANALYZER_TLS_CERT_PASSWORD)
  --tls-export-cert <file>
                         Write the proxy certificate: .pfx/.p12 = PKCS#12 with private
                         key, otherwise public certificate as PEM
  --server-cert <file>   SQL Server public certificate (DER or PEM) used to pin the server leg
  --server-cert-sha256 <hex>
                         Pin the SQL Server certificate by SHA-256 hash instead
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

### TLS Interception (`--tls`)

The proxy is a TLS man-in-the-middle: it terminates the client's TLS with its own certificate and opens a separate TLS session to SQL Server. Forwarding, parsing, logging and dumping then operate on decrypted TDS, so `.tdscap` files hold plaintext TDS and `--read` is unchanged.

```
Client ◄══TLS #1══► TdsProxy (decrypt / log / dump / re-encrypt) ◄══TLS #2══► SQL Server
       proxy cert                                          server cert (pinned via --server-cert / --server-cert-sha256)
```

1. **PreLogin** is forwarded in plaintext; the server's `ENCRYPTION` value (`& 0x03`) selects the mode.
2. **Handshake** — the SQL Server leg (proxy = TLS client) completes first, then the client leg (proxy = TLS server). In TDS 7.x the handshake records ride inside TDS packets, handled by `TdsHandshakeStream` (client→server type `0x12`, server→client mirrors the type the server used, `0x04`).
3. **Forwarding** — decrypted bytes go through the normal `ForwardAsync` pipeline.

| Server ENCRYPTION | Mode | Behaviour |
|---|---|---|
| `ON` (0x01) / `REQ` (0x03) | Full | TLS protects the whole session |
| `OFF` (0x00) | Login-only | TLS ends after the Login7 packet; the rest continues in plaintext on the raw sockets |
| `NOT_SUP` (0x02) / absent | None | Plaintext forwarding |
| Client sends a TLS ClientHello first (`0x16`) | Strict (TDS 8.0) | TLS-first with ALPN `tds/8.0`, no TDS-wrapped handshake |

- **Packet-aligned writes** — `SslStream` coalesces several received records into one read, and SNI-based clients reject a TLS record holding more than one TDS packet (SQL Server sends one packet per record). `WritePacketAlignedAsync` therefore writes one TDS packet per `Write` to any `SslStream` destination.
- **Pinning** — `--server-cert` (DER or PEM file) or `--server-cert-sha256` (hex) pins the SQL Server certificate by SHA-256 hash of its DER bytes, compared in constant time inside the validation callback; the two flags are mutually exclusive. Without a pin any server certificate is accepted and its thumbprint is logged. The public certificate cannot decrypt traffic by itself.
- **Client trust** — the client must trust the proxy certificate (`TrustServerCertificate=true` or a trusted `--tls-cert`). Strict mode ignores `TrustServerCertificate`; export the proxy certificate with `--tls-export-cert proxy.pem` and give it to the client (`ServerCertificate=proxy.pem` in Microsoft.Data.SqlClient). A client-side rejection is logged with a mode-specific hint.
- **Proxy certificate sources** (`TlsSupport.LoadOrCreateProxyCertificate`) — generated self-signed (default), PKCS#12 (`--tls-cert x.pfx`), or PEM (`--tls-cert` + `--tls-key`, or both in one file; encrypted PKCS#8 keys need `--tls-cert-password`). Password fallback: env var `TDSANALYZER_TLS_CERT_PASSWORD`. PEM and generated certificates are round-tripped through PKCS#12 (`WithUsableKey`) because Windows Schannel cannot use ephemeral keys for server authentication. `--tls-export-cert` writes the certificate (`.pfx`/`.p12` = PKCS#12 with key, otherwise public PEM), with owner-only permissions on Unix when a key is written. No Windows certificate-store option: all certificate inputs are files so behaviour is identical on Windows, Linux and macOS.
- **Protocols** — TDS 7.x legs use TLS 1.2 only; strict mode uses the platform defaults with ALPN `tds/8.0`.
- **Security** — logs and dumps contain decrypted traffic, including Login7 credentials.

## TDS Protocol Parsing

### Packet Types (0x01–0x12)

| Type | Name | Direction | Parsing |
|------|------|-----------|---------|
| 0x01 | SQL Batch | C→S | SQL text extracted and displayed |
| 0x02 | Pre-TDS7 Login | C→S | Size only |
| 0x03 | RPC Request | C→S | Full RPC parsing: procedure name, SQL text, all parameters with types and values |
| 0x04 | Tabular Result | S→C | Full token stream parsing |
| 0x06 | Attention | C→S | Cancel signal |
| 0x07 | Bulk Load | C→S | Reassembled across packets; COLMETADATA + ROW/NBCROW + DONE decoded as a result-set table (over 4 MB: size only) |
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
| RETURNVALUE | 0xAC | Output parameter / UDF return value — name, status, type and value, decoded by the same reader as RPC parameters |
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
| Vector | `VECTOR` (0xF5) — float32 and float16 elements decoded as arrays `[0.1, 0.2, ...]`; typed `vector(N)` / `vector(N, float16)` (N = dimensions, derived from the byte length in TYPE_INFO) |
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

4. **Graceful TLS handling** — Without `--tls`, TLS is passed through untouched: the proxy detects TLS records (`0x14`–`0x17`) and logs them clearly rather than showing parse errors. With `--tls`, the proxy terminates TLS on both legs and decodes the plaintext TDS.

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

- **Encrypted connections without `--tls`**: Login7 and later packets protected by TLS cannot be parsed; the proxy logs them as "TLS ApplicationData". Use `--tls` to decode them.
- **TLS interception**: Clients must trust the proxy certificate; TDS 7.x legs use TLS 1.2 only; TLS interception is proxy-mode only (`--read` works on the decrypted dumps).
- **Bulk Load**: payloads over 4 MB (`MaxBulkLoadDecodeBytes` in `TdsMessageAssembler`) are not buffered; only their size is logged. `SqlBulkCopy` sends `json` columns as `varchar(max)`, so that is the type shown in the Bulk Load COLMETADATA.
