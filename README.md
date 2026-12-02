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
dotnet publish -c Release -r linux-x64 --self-contained
dotnet publish -c Release -r win-x64 --self-contained
```

---

## How to Run

```
TDSAnalyzer [options]

Options:
  --listen-port <port>   Port to listen on (default: 11433)
  --server <host>        Target SQL Server hostname or IP (default: localhost)
  --server-port <port>   Target SQL Server port (default: 1433)
  --verbose, -v          Show detailed TDS token information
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

## Example Output

```
[INFO] TDSAnalyzer listening on port 11433
[INFO] Forwarding to sqlserver.local:1433
[INFO] Press Ctrl+C to stop.

[14:32:00.001] New connection from 127.0.0.1:52341
[14:32:00.012] CLIENT → SERVER | Type: PreLogin (0x12) | Status: EOM | Length: 47 | SPID: 0 | PacketID: 0
[14:32:00.034] SERVER → CLIENT | Type: PreLogin (0x12) | Status: EOM | Length: 47 | SPID: 0 | PacketID: 0
[14:32:00.045] CLIENT → SERVER | Type: Login7 (0x10) | Status: EOM | Length: 192 | SPID: 0 | PacketID: 1
[14:32:00.067] SERVER → CLIENT | Type: Tabular Result (0x04) | Status: EOM | Length: 64 | SPID: 52 | PacketID: 1
  Token: ENVCHANGE (0xE3) | ChangeType: 0x01 | Length: 12
  Token: LOGINACK (0xAD) — login acknowledged | Length: 31
  Token: DONE (0xFD) | Status: 0x0000 | CurCmd: 0x0000 | RowCount: 0
[14:32:01.123] CLIENT → SERVER | Type: RPC Request (0x03) | Status: EOM | Length: 256
  RPC: sp_prepexec | Handle: @handle (output)
  SQL: INSERT INTO VectorTable (VectorData) VALUES (@VectorData)
    @handle int OUTPUT = NULL
    @VectorData vector(6) = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6]
[14:32:01.456] SERVER → CLIENT | Type: Tabular Result (0x04) | Status: EOM | Length: 512 | SPID: 52
  Token: DONEINPROC (0xFF) | Status: 0x0031 | CurCmd: 0x00C3 | RowCount: 1
  Token: RETURNSTATUS (0x79) | Value: 0
  Token: DONEPROC (0xFE) | Status: 0x0000 | CurCmd: 0x0000 | RowCount: 0
[14:32:02.000] Connection closed: 127.0.0.1:52341
```

---

## Project Structure

```
TDSAnalyzer/
├── Program.cs                  # Entry point, CLI argument parsing, graceful shutdown
├── TDSAnalyzer.csproj          # .NET 8 project file
├── Proxy/
│   ├── TcpProxy.cs             # TCP proxy: accepts connections, forwards bidirectionally,
│   │                          # sequence-ordered per-connection logging, TLS interception flow
│   ├── TlsSupport.cs           # Proxy certificate generation/loading, SQL Server cert pinning
│   ├── TdsHandshakeStream.cs   # Wraps TLS handshake records in TDS packets (TDS 7.x)
│   ├── DumpReader.cs           # Offline .tdscap file reader
│   └── PcapReader.cs           # Offline Wireshark .pcap / .pcapng reader + TCP reassembly
└── Tds/
    ├── TdsPacketHeader.cs      # 8-byte TDS packet header parsing
    ├── TdsPacketType.cs        # Packet type enum and display names
    ├── TdsMessageAssembler.cs  # Multi-packet message reassembly
    ├── TdsTokenParser.cs       # Token stream + RPC + Login7 + PreLogin parsing
    └── TdsColumnParser.cs      # COLMETADATA / ROW / NBCROW decoding, table display
```

---

## Dump File Format

When `--dump <filepath>` is used, each captured packet is written as:

| Field | Size | Description |
|---|---|---|
| Timestamp | 8 bytes | Unix time in milliseconds (big-endian) |
| Direction | 1 byte | `0x00` = Client→Server, `0x01` = Server→Client |
| Length | 4 bytes | Packet length in bytes (big-endian) |
| Raw bytes | `Length` bytes | Full TDS packet including 8-byte header |

---

## License

MIT — see [LICENSE](LICENSE).
