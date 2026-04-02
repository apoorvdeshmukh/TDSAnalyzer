# TDSAnalyzer

A **TDS (Tabular Data Stream) packet inspection utility** that acts as a TCP proxy between a TDS client and an on-premises SQL Server instance. It captures unencrypted TDS packets and displays them in human-readable form in real time — ideal for **TDS driver developers** who need to debug protocol-level behaviour.

```
┌────────┐   Plaintext TDS   ┌──────────────┐  Plaintext TDS  ┌─────────────┐
│ Client  │ ─────────────────► │ TDSAnalyzer  │ ──────────────► │ SQL Server  │
│ Encrypt │ ◄───────────────── │   (Proxy)    │ ◄────────────── │ On-Prem     │
│ = false │                    │              │                 │ Force Enc   │
└────────┘                    │ 👁 FULL VIEW  │                 │ = No        │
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
  --verbose, -v          Show hex dump of each packet payload
  --dump <filepath>      Write raw captured packets to a binary file
  --help, -h             Show help message
```

### Examples

```bash
# Minimal – proxy to a local SQL Server
dotnet run -- --server sqlserver.local

# Custom listen port
dotnet run -- --listen-port 14330 --server 192.168.1.10 --server-port 1433

# Verbose mode (includes hex dump)
dotnet run -- --server sqlserver.local --verbose

# Capture raw packets to file for offline review
dotnet run -- --server sqlserver.local --dump capture.tdscap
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
  Token: DONE (0xFD) | Status: 0x0000 | RowCount: 0
[14:32:01.123] CLIENT → SERVER | Type: SQL Batch (0x01) | Status: EOM | Length: 72 | SPID: 0 | PacketID: 1
  SQL: SELECT @@VERSION
[14:32:01.456] SERVER → CLIENT | Type: Tabular Result (0x04) | Status: EOM | Length: 512 | SPID: 52 | PacketID: 1
  Token: COLMETADATA (0x81) — column definitions
[14:32:01.457] SERVER → CLIENT | Type: Tabular Result (0x04) | Status: EOM | Length: 128 | SPID: 52 | PacketID: 2
  Token: ROW (0xD1) — data row
  Token: DONE (0xFD) | Status: 0x0010 | RowCount: 1
[14:32:02.000] Connection closed: 127.0.0.1:52341
```

---

## Project Structure

```
TDSAnalyzer/
├── Program.cs              # Entry point, CLI argument parsing, graceful shutdown
├── TDSAnalyzer.csproj      # .NET 8 project file
├── Proxy/
│   └── TcpProxy.cs         # TCP proxy: accepts connections, forwards bidirectionally
└── Tds/
    ├── TdsPacketHeader.cs  # 8-byte TDS packet header parsing
    ├── TdsPacketType.cs    # Packet type constants and names
    └── TdsTokenParser.cs   # Token stream parsing (COLMETADATA, ROW, DONE, ERROR, ...)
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
