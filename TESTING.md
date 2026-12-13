# Decoder verification plan

Use [MS-TDS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds) §2.2.7 as the token inventory. Use the negotiated protocol version and negotiated features to select the grammar. Compare behavior with [SqlClient](https://github.com/dotnet/SqlClient) and [mssql-jdbc](https://github.com/microsoft/mssql-jdbc). A driver can choose different request shapes for the same SQL statement.

## Fast path for every change

```sh
dotnet build TDSAnalyzer.sln -c Release
dotnet test tests/Unit -c Release
```

The product targets .NET 8 and has no package dependencies. Test packages live under `tests/`. The unit suite requires no SQL Server, network traffic, certificate or administrator access after restore. A pull request runs the offline suite on Windows and Linux and a separate SQL Server 2025 regression job. Use `dotnet test TDSAnalyzer.sln` to include integration tests, which skip without explicit opt-in.

For each decoder change add a minimal, independently specified input with an expected value, consumed length, and a following field or token. Test a null, a boundary and a truncated version when applicable. Assert `TracePacket.Tokens` before presentation. Test the renderer separately. Use decimal strings for exact values. Require the same ordered event projection for all legal stream partitions. Include one-byte reads, coalescing, incomplete tails and session interleave.

## Current token inventory

This lists the strongest **sampled** assertion per family in `tests/Unit/DecoderTests.cs`. A boundary case requires the correct token type, expected byte span and a following DONE with a valid zero count. It does not verify every subfield. Section numbers refer to MS-TDS §2.2.7. TVP_ROW is nested in an RPC parameter.

| Sections | Token names | Current check | Next deeper case |
|---|---|---|---|
| 1, 2 | ALTMETADATA, ALTROW | Alternate ID, one computed column and value | Multiple aggregates, BY columns |
| 3, 17, 23 | COLINFO, ORDER, TABNAME | Boundaries | Multipart names, browse columns, multiple ordinals |
| 4, 15, 20 | COLMETADATA, NBCROW, ROW | Typed values and offsets, bitmap crosses byte boundary | Optional metadata, encrypted columns, mixed null patterns |
| 5 | DATACLASSIFICATION | Versions 1 and 2 preserve next row | Check each label, property and rank |
| 6–8 | DONE, DONEINPROC, DONEPROC | Boundaries, validity, legacy and modern widths | Status combinations, cancellation and counts above 32 bits |
| 9, 10, 13 | ENVCHANGE, ERROR, INFO | Boundaries | Routing, transaction IDs, multiple error and info messages |
| 11, 14 | FEATUREEXTACK, LOGINACK | Boundaries and feature-dependent parsing | Reconnect, unknown and missing features |
| 12, 21, 22 | FEDAUTHINFO, SESSIONSTATE, SSPI | 32-bit and 16-bit boundaries only | Synthetic nested offsets and state recovery. Keep credentials opaque |
| 16, 18 | OFFSET, RETURNSTATUS | Boundaries | Signed status and offset units |
| 19 | RETURNVALUE | Typed output, decimal, money, collation, UTF-8 PLP, sentinel | Mixed output and return status in a procedure |
| 24 | TVP_ROW | TVP count and adjacent scalar in an RPC | Default columns, ordering, competing types and multirow TVPs |

All 24 entries have at least a sample. Full conformance also requires token ordering, version and feature interactions, invalid lengths and coverage of the data types inside those tokens. Legacy pre-7 tokens in the enum do not increase this count.

## Integration tests

Use an isolated SQL Server supporting strict encryption, a public server PEM, TCP on loopback and an account able to connect to master and query its own connection via sys.dm_exec_connections. With TDS_TEST_PASSWORD unset the Windows test harness uses integrated authentication. The container sets it for a disposable tds_test login. The optional and mandatory paths require a server that permits both. The test never modifies the certificate store, service, database schema or server settings.

```powershell
$env:TDS_TEST_CERT = (Resolve-Path .\server.pem).Path
$env:TDS_TEST_PORT = '1433'
dotnet test tests/E2E -c Release
```

Check that six cases ran with zero skips. Each runs directly and then through an ephemeral loopback proxy with server and proxy certificate pins. The matrix is Encrypt False, True and Strict, crossed with MARS off and on. Verify actual server encryption and protocol, a streamed RPC with a following integer, concurrent readers when MARS is enabled, a 38-digit decimal, a multi-packet value and a trailing integer. Compare both live log and replay with the known expected values. The temporary directory contains sensitive plaintext during the test. It is deleted at teardown.

## Release gates and expansion

1. Keep PR checks deterministic. Require the offline suite, clean build, no unhandled exceptions and no unaccounted bytes in supported samples.
2. Review changes to the workflow, scripts, builders and assertions. Run the extended matrix manually before releases or when changing driver-specific handling. Never run untrusted pull requests on a machine with real SQL credentials.
3. Add server-specific tests for certificate rejection, TLS passthrough opacity, pooled resets, ATTENTION plus recovery, prepare/execute, TVP, large bulk copy and MARS reuse. Validate capture order as well as end results.
4. Expand transport tests to reordered and retransmitted TCP, gap reporting, PCAPNG interfaces and sequence wrap. Run deterministic truncation sweeps plus seeded randomized chunking and resource-limit checks. Minimize failures to regression fixtures.
5. Track allocated bytes, throughput and maximum retained memory separately for framing, decoding, rendering and live forwarding. Benchmark repeated small commands and large results. Do not infer proxy latency from a decoder microbenchmark.

## Regression inputs and CI

See [CONTRIBUTING.md](CONTRIBUTING.md) for test examples. The Linux source check rejects tracked captures, hex files and opaque encoded strings in test code. Keep traces temporary. A synthetic test can cover a nonconforming message but cannot establish what SQL Server emits.

Every PR runs SqlClient against a fresh SQL Server 2025 Developer container. The job builds from the checked-out commit before generating credentials. It connects on loopback in an internal Docker network with no published ports, pins the server certificate, checks the server major version and requires six passing cases. Only the database container gets the private key. The test login has VIEW SERVER PERFORMANCE STATE for the connection DMV. There are no repository secrets or uploaded dumps. Verify changes to the test harness during review because a PR can modify its own assertions.

The live tests also compare ordered decoded server rows with known results for compact decimal, time, datetime2, datetimeoffset, CP1252, nulls, empty strings, money, sql_variant and, on 2025, JSON and vector. SQL Server 2022 omits only the JSON/vector query.

After the workflow reaches the default branch, open **Actions → Decoder tests → Run workflow**. Choose 2022, 2025 or both and toggle JDBC. The optional JDBC probe checks a streamed prepared statement and trailing integer directly and through the proxy for each encryption mode without MARS. It uses a checksum-verified Microsoft JDBC jar and a pinned JDK. There is no schedule. Pushes to main run offline tests only.

To reproduce the job on a disposable x64 Linux machine with Docker, sudo and OpenSSL, review the [SQL Server license terms](https://go.microsoft.com/fwlink/?linkid=857698) first. The script accepts them for Developer edition. It tests committed HEAD. Run `SERVER=2025 JDBC=false bash .github/scripts/sql-regression.sh`. To run JDBC locally with the .NET suite, set `TDS_JDBC_JAR` to the absolute driver jar path and put Java 17+ on PATH. Windows integrated authentication also requires the matching JDBC authentication DLL on PATH. Never commit local credentials, keys or raw live dumps.
