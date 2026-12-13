# TDSAnalyzer architecture

## Ownership and flow

```text
TCP proxy → optional TLS termination ─┐
DumpReader → direction records ───────┼→ TraceDecoder → TdsMessageAssembler
PcapReader → TCP reassembly ──────────┘       ↓ per SMP session     ↓ EOM
                                                  TdsTokenParser / TdsColumnParser
                                                             ↓
                                                 TracePacket + TokenSpan
                                                             ↓
                                             TraceRenderer → console + log
```

| Responsibility | Owner and invariant |
|---|---|
| CLI | `Program.cs` selects input, logging and output view once at startup. |
| Transport | `Proxy/TcpProxy.cs` forwards before inspection. One read loop per direction. An arrival sequence orders deferred log output and exchange IDs. Forwarding and dump writing are independent from rendering. |
| Encryption | `Proxy/TlsSupport.cs` loads or generates certificates. `Proxy/TdsHandshakeStream.cs` wraps 7.x TLS handshake messages without over-reading. Strict uses TLS first and ALPN tds/8.0. |
| TLS writes | `Proxy/FrameWriter.cs` carries partial header state across reads. A write cannot combine frames. SMP has a little-endian 32-bit size at +4. TDS has a big-endian 16-bit size at +2. Partial frames may require multiple writes. |
| Offline input | `Proxy/DumpReader.cs` reads 13-byte record headers. `Proxy/PcapReader.cs` tracks TCP sequence numbers per flow and direction before delivering ordered bytes. |
| Framing | `Tds/TraceDecoder.cs` buffers incomplete TDS, TLS or SMP frames. A data frame routes to its SID. SYN and FIN clear local channel state. `TdsPacketHeader.cs` and `TdsPacketType.cs` define packet fields and names. |
| Assembly | `Tds/TdsMessageAssembler.cs` uses complete single-packet buffers directly. Longer messages accumulate until EOM. Bulk payloads above 4 MiB and other assembled messages above 64 MiB receive size diagnostics. |
| Token and request grammar | `Tds/TdsTokenParser.cs` handles prelogin, login, requests, results and outputs. LOGINACK determines DONE width. FEATUREEXTACK supplies CEK and sensitivity context. `Tds/MetadataReader.cs` handles alternate columns, classification and TVPs. |
| Type system | `Tds/TdsColumnParser.cs` shares TYPE_INFO and scalar decoding across ROW, NBCROW, RPC and RETURNVALUE. `Tds/WireValue.cs` handles PLP, exact decimals and code pages. |
| Rendering | `Tds/TraceRenderer.cs` renders packet headers, message-relative token offsets, bounded row previews and request IDs. Each connection owns one exchange tracker. |
| Tests | `tests/Unit/DecoderTests.cs` covers byte semantics, framing and rendering. `tests/E2E/SqlTests.cs` exercises SQL Server, the proxy and replay. See [TESTING.md](TESTING.md). |

## State and error handling

Each direction has a decoder. SMP sessions have independent fragment and message buffers. Negotiation state is shared among the logical streams in that direction. A capture without LOGINACK assumes modern DONE width unless the bytes indicate ambiguity. A missing feature handshake can require a CEK-table retry. The decoder cannot recover all midstream context.

`TracePacket` holds the original packet payload, diagnostics and completed token spans. Offsets count bytes in the assembled message body, excluding packet headers. `TokenSpan` carries row cells, column metadata and valid counts. Other tokens still use text details. A wire NULL is a null reference. Presentation quotes a literal NULL and empty string. Renderers preview up to 20 consecutive rows of a schema and shorten long cells. Decoding still materializes each complete message and its decoded rows. The preview is not a memory bound.

Requests are correlated per SID in observed order. Q numbers are analyzer-local labels. They are not transmitted by the server. Midstream responses may have no label. A header EOM means the wire message ended. It does not guarantee that all fields were understood. Unsupported or malformed input should produce diagnostics. Raw TLS records are opaque unless interception was active.

## TLS lifecycle

For 7.x, exchange PRELOGIN first. ENCRYPT_OFF uses login-only TLS, ENCRYPT_ON and ENCRYPT_REQ use full-session TLS, and ENCRYPT_NOT_SUP uses plaintext. Interception uses separate TLS 1.2 legs for 7.x. After login-only forwarding the TLS wrappers are dropped without sending a close notification into the plaintext phase. Strict negotiates TLS first on both legs. Certificate pins refer to the server on the upstream leg and the proxy on the client leg. The CLI accepts certificate files without changing system trust. Dumps can contain decrypted credentials.

## Limits

- The proxy does not implement full protocol validation, Always Encrypted value decryption, complete legacy TDS support or arbitrary TLS capture decryption.
- Classification, security tokens and TVPs include summary or boundary-only fields. See the token inventory for the exact assertions.
- Packet capture reassembly cannot replace missing bytes. Review diagnostics before using a trace to draw conclusions.


## CLI interface

See [README](README.md#how-to-run) for the full CLI. Use --format tree, timeline or exchange and --loopback for local-only tests. The dump layout is documented [here](README.md#dump-file-format).

## Test boundaries

The test writers in tests/Unit construct messages independently of the decoder. SqlValue separates type metadata from row bytes. TdsMessageBuilder and TdsRpcBuilder compose responses and requests. Replay tests create temporary dump records with explicit stream boundaries.

The separate tests/E2E project drives SqlClient and optionally JdbcProbe.java directly and through a loopback proxy. Tests read server records from each temporary dump with TraceDecoder and also check live and replay output. The CI script in .github/scripts/sql-regression.sh provisions the isolated SQL Server instance. See [TESTING.md](TESTING.md).
