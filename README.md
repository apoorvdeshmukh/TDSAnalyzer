# TDSAnalyzer

A **TDS (Tabular Data Stream) packet inspection utility** that acts as a TCP proxy between a TDS client and an on-premises SQL Server instance. It captures unencrypted TDS packets and displays them in human-readable form in real time — ideal for **TDS driver developers** who need to debug protocol-level behaviour.

```
┌────────┐   Plaintext TDS    ┌──────────────┐  Plaintext TDS  ┌─────────────┐
│ Client │ ─────────────────► │ TDSAnalyzer  │ ──────────────► │ SQL Server  │
│ Encrypt│ ◄───────────────── │   (Proxy)    │ ◄────────────── │ On-Prem     │
│ = false│                    │              │                 │ Force Enc   │
└────────┘                    │👁 FULL VIEW  │                 │ = No        │
                              └──────────────┘                 └─────────────┘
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
| SQL Server | On-premises instance with **Force Encryption = No** (SQL Server Configuration Manager → Protocols → Flags) |
| Client | Connecting with `Encrypt=false` in the connection string |
| .NET SDK | [.NET 8](https://dotnet.microsoft.com/download/dotnet/8.0) or later |

> **Note:** TLS/encrypted traffic is not supported in the current version. TDSAnalyzer is scoped to plaintext TDS traffic only. Azure SQL Database and any SQL Server instance with Force Encryption = Yes are not supported at this time.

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
│   │                          # sequence-ordered per-connection logging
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
