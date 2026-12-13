# TDSAnalyzer

A **TDS (Tabular Data Stream) packet inspection utility** that acts as a TCP proxy between a TDS client and a SQL Server instance. It captures TDS packets and displays them in human-readable form in real time — ideal for **TDS driver developers** who need to debug protocol-level behaviour. Encrypted connections are supported with `--tls` (see [TLS interception](#tls-interception)).

```
┌────────┐   Plaintext TDS    ┌──────────────┐  Plaintext TDS  ┌─────────────┐
│ Client │ ─────────────────► │ TDSAnalyzer  │ ──────────────► │ SQL Server  │
│ Encrypt│ ◄───────────────── │   (Proxy)    │ ◄────────────── │ On-Prem     │
│ = false│                    │              │                 │ Force Enc   │
└────────┘                    │👁 FULL VIEW  │                 │ = No        │
                              └──────────────┘                 └─────────────┘

With --tls:   Client ══TLS══► TDSAnalyzer (decrypts, logs) ══TLS══► SQL Server
```

---

## Target Audience

TDS driver developers who want to:
- Inspect raw TDS wire traffic in real time without modifying the client or server.
- Debug protocol handshakes, query execution, result sets, and error handling.
- Capture packet dumps for offline analysis.

---

## Prerequisites

| Requirement | Details |
|---|---|
| SQL Server | Without `--tls`: instance with **Force Encryption = No** (SQL Server Configuration Manager → Protocols → Flags). With `--tls`: any instance, including self-signed certificates |
| Client | Without `--tls`: `Encrypt=false`. With `--tls`: `Encrypt=true;TrustServerCertificate=true` (or a certificate trusted by the client, see `--tls-cert`) |
| .NET SDK | [.NET 8](https://dotnet.microsoft.com/download/dotnet/8.0) or later |

> **Note:** Without `--tls`, encrypted traffic is passed through untouched and only the TLS records are summarised. Azure SQL Database has not been tested.

---

## TLS interception

`--tls` makes the proxy a TLS man-in-the-middle so encrypted connections can be decoded. It terminates the client's TLS session with its own certificate and opens a separate TLS session to SQL Server; everything in between is decoded, logged and dumped as plaintext TDS (all existing outputs and `--read` work unchanged).

```bash
# SQL Server has a self-signed certificate; pin it so the proxy only talks to that server
dotnet run -- --server sqlserver.local --tls --server-cert sql-cert.cer --verbose --dump capture --log capture
```
```
Server=localhost,11433;Integrated Security=SSPI;Encrypt=true;TrustServerCertificate=true;
```

- The mode follows the server's PreLogin `ENCRYPTION` value: whole-session TLS (`ENCRYPT_ON`/`ENCRYPT_REQ`), login-only TLS (`ENCRYPT_OFF`, only Login7 is encrypted), or plaintext (`ENCRYPT_NOT_SUP`). TDS 8.0 strict mode (`Encrypt=Strict`, TLS-first with ALPN `tds/8.0`) is also handled.
- `--server-cert` / `--server-cert-sha256` are a **pin**, not a decryption key: a public certificate alone cannot decrypt TLS traffic. The proxy rejects any server that presents a different certificate. Without a pin the proxy accepts any server certificate and logs its SHA-256 thumbprint.
- Clients must trust the proxy certificate. `TrustServerCertificate=true` does this; otherwise give the proxy a certificate the client trusts with `--tls-cert` (strict mode always requires a trusted certificate).
- TDS 7.x legs use TLS 1.2 only; strict mode negotiates TLS 1.2/1.3.
- **Logs and dumps contain decrypted traffic, including credentials in Login7 packets.** Protect them accordingly.

### Certificate options

All certificate options are cross-platform (Windows, Linux, macOS) and take files; there is no Windows certificate-store option.

| Option | Purpose |
|--------|---------|
| `--tls-cert <file>` | Certificate presented to clients: PKCS#12 (`.pfx`/`.p12`, with private key) or PEM (private key in the same file or via `--tls-key`). Default: generated self-signed certificate (SANs: `localhost`, loopback, machine name, `--server`) |
| `--tls-key <file>` | PEM private key (PKCS#8, PKCS#1 or encrypted PKCS#8) for a PEM `--tls-cert` |
| `--tls-cert-password <pw>` | Password for a PKCS#12 `--tls-cert`, an encrypted PEM key, or a `.pfx`/`.p12` `--tls-export-cert`. Prefer the environment variable `TDSANALYZER_TLS_CERT_PASSWORD`, which keeps it out of the process list and shell history |
| `--tls-export-cert <file>` | Write the proxy certificate: `.pfx`/`.p12` = PKCS#12 with private key (reuse it later with `--tls-cert`, so the certificate stays stable across runs); any other extension = public certificate as PEM (give it to clients to trust) |
| `--server-cert <file>` | SQL Server public certificate (DER or PEM) to pin |
| `--server-cert-sha256 <hex>` | Pin by SHA-256 hash (64 hex digits, `:` `-` or spaces allowed) instead of providing the file |

```bash
# Generate once, reuse and share with clients
dotnet run -- --server sqlserver.local --tls --tls-export-cert proxy.pfx --tls-cert-password s3cret
dotnet run -- --server sqlserver.local --tls --tls-cert proxy.pfx --tls-cert-password s3cret

# PEM certificate and key (e.g. from openssl / Let's Encrypt), password via environment
export TDSANALYZER_TLS_CERT_PASSWORD=s3cret
dotnet run -- --server sqlserver.local --tls --tls-cert fullchain.pem --tls-key privkey.pem

# Pin the SQL Server certificate by hash (SHA-256 of the DER certificate)
dotnet run -- --server sqlserver.local --tls --server-cert-sha256 DC:54:D1:...:2B:CF
```

Strict mode (`Encrypt=Strict`) ignores `TrustServerCertificate`, so the client must be told to trust the proxy certificate. With Microsoft.Data.SqlClient (verified with 7.1.2) export the proxy's public certificate and point the client at it; no trust-store changes are needed. The generated certificate is new on every start, and the export is rewritten each time:

```bash
dotnet run -- --server sqlserver.local --tls --tls-export-cert proxy.pem --server-cert sql-cert.cer
```
```
Server=localhost,11433;Integrated Security=SSPI;Encrypt=Strict;ServerCertificate=proxy.pem;
```

`--tls-cert`, `--tls-key`, `--tls-cert-password`, `--tls-export-cert`, `--server-cert` and `--server-cert-sha256` require `--tls`. `--server-cert` and `--server-cert-sha256` are mutually exclusive.

---

## How to Build

```bash
dotnet build
```

Or publish a self-contained executable:

```bash
dotnet publish TDSAnalyzer.csproj -c Release -r linux-x64 --self-contained
dotnet publish TDSAnalyzer.csproj -c Release -r win-x64 --self-contained
```

---

## How to Run

```
TDSAnalyzer [options]

Options:
  --listen-port <port>   Port to listen on (default: 11433)
  --server <host>        Target SQL Server hostname or IP (default: localhost)
  --server-port <port>   Target SQL Server port (default: 1433)
  --format <view>        tree (default), timeline or exchange
  --loopback             Restrict proxy to IPv4 loopback
  --verbose, -v          Compatibility flag
  --hex                  Show hex dump of each packet payload
  --dump <filepath>      Write per-connection binary dumps (e.g. capture_001.tdscap)
  --log <filepath>       Write human-readable logs.
                          - Proxy mode: per-connection files (e.g. capture_001.txt).
                          - --read on .tdscap: combined output to the given file.
                          - --read on .pcap/.pcapng: combined output to the given
                            file AND a per-connection file (capture_001.txt,
                            capture_002.txt, ...) for each TDS conversation.
                         All output is also echoed to the console.
  --passthrough          Pure proxy mode: forward bytes as-is, parse on the side
  --tls                  Intercept TLS (proxy mode only): terminate the client's TLS
                         with the proxy certificate, open a separate TLS session to
                         SQL Server and decode the traffic as plaintext TDS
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
  --server-cert <file>   SQL Server public certificate (DER or PEM); the proxy only
                         accepts a server presenting exactly this certificate
  --server-cert-sha256 <hex>
                         Pin the SQL Server certificate by SHA-256 hash instead
  --read <filepath>      Read a capture file offline (.tdscap, .pcap, or .pcapng).
                         For pcap/pcapng files, use --server-port to identify the SQL side.
  --help, -h             Show this help message
```

### Examples

```bash
# Minimal – proxy to a local SQL Server
dotnet run -- --server sqlserver.local

# Custom listen port
dotnet run -- --listen-port 14330 --server 192.168.1.10 --server-port 1433

# Verbose mode (detailed token parsing)
dotnet run -- --server sqlserver.local --verbose

# Capture binary dumps + human-readable logs per connection
dotnet run -- --server sqlserver.local --dump capture --log capture

# Decode encrypted connections (client uses Encrypt=true;TrustServerCertificate=true)
dotnet run -- --server sqlserver.local --tls --server-cert sql-cert.cer --verbose

# Read a previously captured dump file offline
dotnet run -- --read capture_001.tdscap --verbose

# Read a Wireshark capture (auto-detected by magic bytes; supports .pcap and .pcapng).
# Use --server-port to tell TDSAnalyzer which side of each TCP flow is SQL Server.
dotnet run -- --read traffic.pcapng --server-port 1433 --verbose

# Same as above, but also write a combined log to traffic.txt and one per-connection
# file per TDS conversation (traffic_001.txt, traffic_002.txt, ...).
dotnet run -- --read traffic.pcapng --server-port 1433 --verbose --log traffic.txt
```

Then point your client at `localhost:11433` (or whatever `--listen-port` you chose) instead of the real SQL Server address:

```
Server=localhost,11433;Database=MyDb;User Id=sa;Password=Secret;Encrypt=false;
```

---

## Output formats

The default `--format tree` shows the packet header, token offsets in the assembled payload, row previews and completion status. `--format timeline` gives one line per packet. `--format exchange` groups SQL, parameters and results using a request label per connection and logical session. Apply the same flags to the proxy or to `--read`. `--verbose` remains accepted for existing scripts. `--hex` adds payload bytes. Use `--loopback` to restrict a local proxy to IPv4 loopback.

```sh
dotnet run -- --read capture_001.tdscap
dotnet run -- --read capture_001.tdscap --format timeline
dotnet run -- --loopback --server localhost --tls --server-cert server.pem --format exchange
```

**Protocol tree** (abbreviated)

```text
[05:30:00.000] #1 SERVER --> CLIENT  Tabular Result  1 row  41 B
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

**Timeline**

```text
[05:30:00.000] #1 SERVER --> CLIENT  Tabular Result  1 row  41 B  DONE count=1
```

**Exchange** (abbreviated)

```text
[05:30:00.000] #1 CLIENT --> SERVER  Q0001  SQL Batch
    SQL: SELECT 42 AS x
[05:30:00.001] #2 SERVER --> CLIENT  Q0001  Tabular Result  1 row
    | x    |
    | int  |
    |------|
    | 42   |
```

Packet length includes the header. Token offsets start at zero within the assembled payload. A valid zero count differs from `unavailable` when DONE_COUNT is clear. Table previews show up to 20 rows at a time. Full captures can include secrets.

## Testing and development

```sh
dotnet test tests/Unit -c Release
```

The executable uses the .NET 8 runtime only. Test projects have independent package references. See [TESTING.md](TESTING.md) for the 24-token inventory and the SQL Server matrix. PRs exercise SQL Server 2025 in a disposable container. Extended JDBC and version checks run on demand. See [CONTRIBUTING.md](CONTRIBUTING.md) for a typed test example. [ARCHITECTURE.md](ARCHITECTURE.md) describes the decoder, TLS forwarding and known limits.


## Dump File Format

When `--dump <filepath>` is used, each stream read is written as:

| Field | Size | Description |
|---|---|---|
| Timestamp | 8 bytes | Unix time in milliseconds (big-endian) |
| Direction | 1 byte | `0x00` = Client→Server, `0x01` = Server→Client |
| Length | 4 bytes | Chunk length in bytes (big-endian) |
| Raw bytes | `Length` bytes | Stream chunk, possibly partial or multiple packets |

---

## License

MIT — see [LICENSE](LICENSE).
