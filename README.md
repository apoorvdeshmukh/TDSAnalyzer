# TDSAnalyzer

Inspect SQL Server Tabular Data Stream (TDS) traffic in a live TCP proxy or replay a capture offline. Use the [protocol tree](#output-formats) for token offsets and values, the timeline for a quick scan, or the exchange view to follow a query and its results.

## What the proxy can see

```mermaid
flowchart LR
    C["SQL client"] <-->|"TCP 11433"| P["TDSAnalyzer"]
    P <-->|"TCP 1433"| S["SQL Server"]
    P --> D["Live output"]
    P -.-> F["Optional .tdscap dump"]
    F --> R["Offline replay"]
    N["PCAP or PCAPNG"] --> R
```

The diagram shows default ports. Visibility depends on the negotiated encryption mode.

| Connection | Default forwarding | Live interception with `--tls` |
|---|---|---|
| Plaintext | TDS messages | TDS messages |
| Login-only TLS | Opaque encrypted login, then plaintext TDS | Decrypted login, then plaintext TDS |
| Full-session TLS after PRELOGIN | PRELOGIN and opaque TLS records | PRELOGIN and decrypted TDS |
| Strict TLS before PRELOGIN | Opaque TLS records | Decrypted TDS including PRELOGIN |

## How to build

Install the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). Run the following commands from the repository root. The CLI has no external package dependencies.

```sh
dotnet build TDSAnalyzer.csproj -c Release
dotnet run -- --help
```

To publish a self-contained executable, choose the target platform.

```sh
dotnet publish TDSAnalyzer.csproj -c Release -r linux-x64 --self-contained
dotnet publish TDSAnalyzer.csproj -c Release -r win-x64 --self-contained
```

## How to run

### Live proxy

For a local SQL Server listening on TCP port 1433, start the proxy in a terminal.

```sh
dotnet run -- --loopback --server 127.0.0.1 --dump capture --log capture
```

Connect the client to the **proxy** on port 11433. For example, on a Windows development machine where SQL Server permits optional encryption, use this SqlClient connection string.

```text
Server=tcp:127.0.0.1,11433;Database=master;Integrated Security=true;Encrypt=false;
```

Run `SELECT 42 AS x` in the client. The first connection writes `capture_001.tdscap` and `capture_001.txt` in the working directory. Use fresh paths for each run. Stop the proxy with Ctrl+C.

Without `--tls`, the proxy forwards traffic unchanged. It decodes plaintext and reports opaque TLS records. Even with `Encrypt=false`, SQL Server can protect the login or require encryption for the entire session. To see encrypted queries and responses, use [TLS interception](#tls-interception).

**Protect the output.** SQL, parameters, result rows and authentication data can appear in captures, logs or console output. Use disposable data and keep these files out of Git. Use `--loopback` for local tests. The default listener binds to all IPv4 interfaces.

### Offline replay

Replay works without a running SQL Server. The reader detects PCAP and PCAPNG by file signature and otherwise expects a [TDSAnalyzer dump](#dump-file-format).

```sh
dotnet run -- --read capture_001.tdscap
dotnet run -- --read capture_001.tdscap --format timeline
dotnet run -- --read traffic.pcapng --server-port 1433 --format exchange --log traffic.txt
```

For network captures, set `--server-port` to the SQL side of the captured flow. The last command writes a combined log and separate files such as `traffic_001.txt`. Use a different path for the log and input. Offline replay cannot decrypt a previously encrypted capture. A dump recorded during live interception contains the plaintext TDS observed during interception.

### Command reference

| Option | Behavior |
|---|---|
| `--server <host>` | Upstream SQL Server host, default `localhost` |
| `--server-port <port>` | Upstream port or SQL port for PCAP/PCAPNG, default `1433` |
| `--listen-port <port>` | Proxy port, default `11433` |
| `--loopback` | Bind to `127.0.0.1` only |
| `--read <file>` | Read a `.tdscap`, `.pcap` or `.pcapng` file instead of starting the proxy |
| `--format <view>` | `tree` (default), `timeline` or `exchange` |
| `--hex` | Append packet payload bytes to the selected view |
| `--verbose`, `-v` | Accepted for compatibility. Does not change the view or enable additional parsing |
| `--dump <path>` | Write one binary dump per live connection |
| `--log <path>` | Also write console output to per-connection logs in proxy mode, a combined log for dump replay, or both combined and per-connection logs for PCAP/PCAPNG |
| `--tls` | Intercept TLS in the live proxy. See [certificate options](#certificate-options) |
| `--help`, `-h` | Print usage and exit |

## Output formats

Use the same `--format` options for live and offline traffic. These examples show the same synthetic request and response replayed from a dump. The final file summary is omitted.

### Protocol tree (default)

`--format tree` shows packet headers, token sizes and offsets, row previews and completion status.

```text
[05:30:00.000] #1 CLIENT --> SERVER  Q0001  SQL Batch  58 B
  ├─ Header  0x01  0x01 (EOM)  SPID 0  Packet 1
  │    SQL: SELECT 42 AS x
  └─ End of message
[05:30:00.001] #2 SERVER --> CLIENT  Q0001  Tabular Result  1 row  41 B
  ├─ Header  0x04  0x01 (EOM)  SPID 0  Packet 1
  │  +0000  14 B  Token: COLMETADATA (0x81) — 1 column(s): x (0x26 int)
  │  +000E  6 B  ROW
  │    | x    |
  │    | int  |
  │    |------|
  │    | 42   |
  │  +0014  13 B  Token: DONE (0xFD) | Status: 0x0010 (DONE_COUNT) | CurCmd: 0x00C1 | RowCount: 1
  └─ End of message
```

Packet length includes the eight-byte header. Token offsets are hexadecimal byte offsets in the assembled message body, starting at zero. For a multi-packet message the decoder reports tokens when it reaches end of message (EOM). A valid zero row count differs from `unavailable` when the DONE_COUNT flag is clear.

### Timeline

`--format timeline` summarizes each TDS packet on one line. It highlights SQL, RPCs, selected diagnostics and completion counts. Use the tree for full details. Adding `--hex` produces extra lines.

```text
[05:30:00.000] #1 CLIENT --> SERVER  Q0001  SQL Batch  58 B  SQL: SELECT 42 AS x
[05:30:00.001] #2 SERVER --> CLIENT  Q0001  Tabular Result  1 row  41 B  DONE count=1
```

### Exchange

`--format exchange` omits packet headers and token offsets so you can read the statement and its results together.

```text
[05:30:00.000] #1 CLIENT --> SERVER  Q0001  SQL Batch
    SQL: SELECT 42 AS x
[05:30:00.001] #2 SERVER --> CLIENT  Q0001  Tabular Result  1 row
    | x    |
    | int  |
    |------|
    | 42   |
  Token: DONE (0xFD) | Status: 0x0010 (DONE_COUNT) | CurCmd: 0x00C1 | RowCount: 1
```

`Q0001` is a local request label assigned per connection. The analyzer tracks requests separately for each MARS session (`SID`). A capture that starts mid-request can lack a label. Tree and exchange show up to 20 consecutive rows per table preview and shorten long cells.

## TLS interception

Use `--tls` on an authorized development connection. The proxy establishes separate TLS sessions with the client and SQL Server when encryption is negotiated. It can inspect the TDS bytes between them. This also exposes sensitive login data in dumps.

```sh
dotnet run -- --loopback --server 127.0.0.1 --tls --server-cert server.pem --tls-export-cert proxy.pem --format exchange
```

1. Obtain the SQL Server public certificate from a trusted source. `--server-cert server.pem` pins the upstream certificate. **Without a pin, the proxy accepts any server certificate.**
2. The proxy exports its own public certificate to `proxy.pem`. Give the client access to that file. A generated certificate changes each time the proxy starts.
3. Connect to the proxy with a client that supports certificate pinning. For example, use Microsoft.Data.SqlClient with the absolute path to the exported certificate on the client machine.

```text
Server=tcp:127.0.0.1,11433;Database=master;Integrated Security=true;Encrypt=Strict;ServerCertificate=C:\tds\proxy.pem;
```

| Client setting | What to expect |
|---|---|
| `Encrypt=False` | With TDS 7.x and login-only encryption, TLS ends after LOGIN7. Server policy can require full encryption |
| `Encrypt=True` | TDS 7.x starts with PRELOGIN. The proxy uses TLS 1.2 for the negotiated TLS connections |
| `Encrypt=Strict` | Requires a TDS 8.0 endpoint. TLS starts before PRELOGIN with ALPN `tds/8.0`. The platform negotiates the TLS version |

For mandatory encryption, use a proxy certificate the client trusts or pin it with a compatible driver. `TrustServerCertificate=true` bypasses certificate validation in non-strict modes and cannot bypass strict validation. See [SqlClient encryption and certificate validation](https://learn.microsoft.com/en-us/sql/connect/ado-net/encryption-and-certificate-validation). Azure SQL Database is outside the current test matrix.

### Certificate options

These options apply to the live proxy with `--tls`. Choose at most one upstream pin. The CLI uses files and does not change the system trust store.

| Option | Purpose |
|---|---|
| `--server-cert <file>` | Pin SQL Server's public certificate in DER or PEM format |
| `--server-cert-sha256 <hex>` | Pin the SHA-256 digest of the DER certificate. Use 64 hex digits with optional colons, hyphens or spaces |
| `--tls-cert <file>` | Present a PKCS#12 file (`.pfx` or `.p12`) with private key or a PEM certificate with embedded or separate key. By default the proxy generates a self-signed certificate |
| `--tls-key <file>` | Supply a separate PEM private key with `--tls-cert` |
| `--tls-cert-password <password>` | Password for a PKCS#12 file or encrypted PEM key. Prefer `TDSANALYZER_TLS_CERT_PASSWORD` to avoid recording the password in command history |
| `--tls-export-cert <file>` | A `.pfx` or `.p12` export includes the private key. Other extensions export only the public certificate as PEM |

To reuse the same proxy identity across restarts, set `TDSANALYZER_TLS_CERT_PASSWORD` securely, run the first command once, then stop the proxy and use the second command on later starts. Keep the PFX private. Distribute only the public PEM to clients.

```sh
dotnet run -- --loopback --tls --server-cert server.pem --tls-export-cert proxy.pfx
dotnet run -- --loopback --tls --server-cert server.pem --tls-cert proxy.pfx --tls-export-cert proxy.pem
```

## Testing and development

```sh
dotnet build TDSAnalyzer.sln -c Release
dotnet test tests/Unit -c Release --no-build
```

Pull requests run offline tests on Windows and Linux and SqlClient regressions against a disposable SQL Server 2025 container. Additional SQL Server versions and JDBC run on demand. See [TESTING.md](TESTING.md) for the 24-token inventory, local setup and CI matrix, [CONTRIBUTING.md](CONTRIBUTING.md) for typed test examples and [ARCHITECTURE.md](ARCHITECTURE.md) for the decoder and its limits.

## Dump file format

A `.tdscap` file contains consecutive records for one connection. Each record corresponds to one stream read. A read can contain part of a packet or several packets.

| Field | Size | Description |
|---|---|---|
| Timestamp | 8 bytes | Unix time in milliseconds, big-endian |
| Direction | 1 byte | `0x00` client to server or `0x01` server to client |
| Length | 4 bytes | Chunk length in bytes, big-endian |
| Raw bytes | Length bytes | Bytes forwarded by the proxy, including plaintext when intercepted |

## License

MIT — see [LICENSE](LICENSE).
