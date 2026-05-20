---
applyTo: "**"
---

# TDSAnalyzer Architecture

## Project Constraints

- **Zero NuGet dependencies** — Pure .NET 8 runtime only.
- **Single project** — One console app. No test projects, no libraries.
- **Target framework** — `net8.0` only.
- **Namespace** — `TDSAnalyzer` root (`TDSAnalyzer.Tds`, `TDSAnalyzer.Proxy`).

## File Responsibilities

| File | Responsibility | Key Methods |
|------|---------------|-------------|
| `Program.cs` | CLI argument parsing, mode dispatch | `Main()` |
| `Proxy/TcpProxy.cs` | TCP proxy engine (`TdsProxy` class), per-connection logging, dump/log file management, sequence-ordered output queue (`ConnectionLogger`) | `RunAsync()`, `ForwardPassthroughAsync()`, `ConnectionLogger.NextSequence()`, `ConnectionLogger.WriteOrdered()`, `ConnectionLogger.FlushPending()` |
| `Proxy/DumpReader.cs` | Offline `.tdscap` file reader, frame parsing | `ReadDumpAsync()` |
| `Proxy/PcapReader.cs` | Offline Wireshark `.pcap` / `.pcapng` reader; link-layer + IP + TCP decode + per-flow TCP reassembly feeding the existing TDS pipeline; per-connection log file fan-out via `WriteFlowLine` | `ReadPcapAsync()`, `TdsFlowProcessor.ProcessTcpSegment()`, `TdsFlowProcessor.Dispose()` |
| `Tds/TdsPacketType.cs` | Packet type enum (0x01–0x12) | — |
| `Tds/TdsPacketHeader.cs` | 8-byte TDS header parser | `Parse()` |
| `Tds/TdsMessageAssembler.cs` | Multi-packet message reassembly for TabularResult, RPC, SQLBatch | `ProcessPacket()` |
| `Tds/TdsTokenParser.cs` | Token stream, RPC Request, Login7, PreLogin parsing | `ParseTabularResult()`, `ParseRpcRequest()`, `ParseLogin7()`, `ParsePreLogin()` |
| `Tds/TdsColumnParser.cs` | COLMETADATA/ROW/NBCROW decoding, result set table formatting, `TdsDataType` enum | `TryParseColumns()`, `ReadRow()`, `ReadNbcRow()`, `FormatTable()` |

## Data Flow

```
Client ──TCP──► TdsProxy.ForwardPassthroughAsync(C→S) ──TCP──► SQL Server
                     │  (1) arrivalTime = DateTime.Now   ← captured BEFORE forward
                     │  (2) sequence    = log.NextSequence()
                     │  (3) raw bytes forwarded immediately
                     ├── Reassembly buffer → TdsPacketHeader.Parse()
                     ├── TdsMessageAssembler.ProcessPacket() → accumulate
                     │       └── (on EOM) → TdsTokenParser.Parse*() → IEnumerable<string>
                     ├── .tdscap dump file (arrivalTime + direction + raw bytes)
                     └── log.WriteOrdered(sequence, lines)
                             └── priority queue drains in strict sequence order →
                                 ├── Console (under static _consoleLock for cross-conn atomicity)
                                 └── per-connection .txt log file
```

**Ordering guarantees:**
- Within a connection, lines appear in true byte-arrival order across both directions — not lock-acquisition order.
- Across connections, each connection's multi-line block emits atomically to the console (no interleaving at block granularity); block-vs-block ordering across connections is approximately arrival order but not strictly serialized.

## Parser Output Convention

All parsers return `IEnumerable<string>` — one line per log entry. They **never** write to Console directly. The caller handles output routing. Use `yield return` for streaming.

## Binary Parsing Pattern

All parsers track position with a mutable `int pos` variable:

```csharp
int pos = offset;
if (pos + 2 > end) yield break;                    // bounds check BEFORE every read
ushort value = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pos));
pos += 2;
```

## Where to Add Things

| Task | Files to Modify |
|------|----------------|
| New TDS token type | `TdsTokenParser.cs` (constant + switch case in `ParseTabularResult`) |
| New SQL data type | `TdsColumnParser.cs` (`TdsDataType` enum + `TryParseColumns` + `ReadRow` + `ReadNbcRow`) AND `TdsTokenParser.cs` (`TryReadRpcParam`) |
| New packet type | `TdsPacketType.cs` (enum) + `TdsTokenParser.cs` (parser method) + `TdsMessageAssembler.cs` (assembly logic) |
| New CLI flag | `Program.cs` (argument parsing) + `TcpProxy.cs` (usage) |
| New PreLogin option | `TdsTokenParser.cs` (`ParsePreLogin` method) |
| New Feature Extension | `TdsTokenParser.cs` (feature ID constant + switch case in `ParseFeatureExtAck` and `ParseLogin7FeatureExt`) |
| New link-layer / pcap format | `Proxy/PcapReader.cs` (`ProcessFrame` switch case + new `LinkType*` constant) |

## Dump File Format (.tdscap)

Each frame:
```
Timestamp    8 bytes  (big-endian, Unix milliseconds)
Direction    1 byte   (0x00 = C→S, 0x01 = S→C)
Length       4 bytes  (big-endian, payload byte count)
Payload      N bytes  (raw TDS packet including 8-byte header)
```

## Keeping This File Up to Date

This file is auto-loaded by Copilot for every file in the repo. When making code changes:
- **New source file** → add to File Responsibilities table above.
- **New packet type or message type** → add to "Where to Add Things" table.
- **Changed method signatures or data flow** → update Data Flow diagram.
- **New project constraints** → add to Project Constraints list.

See also: `.github/copilot-instructions.md` § Documentation Maintenance for the full list of files to keep in sync.
