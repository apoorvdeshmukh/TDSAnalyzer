# Decoder verification plan

Use [MS-TDS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds) §2.2.7 as the token inventory. Use the negotiated protocol version and negotiated features to select the grammar. Compare behavior with [SqlClient](https://github.com/dotnet/SqlClient) and [mssql-jdbc](https://github.com/microsoft/mssql-jdbc). A driver can choose different request shapes for the same SQL statement.

## Fast path for every change

```sh
dotnet build TDSAnalyzer.sln -c Release
dotnet test tests/Unit -c Release --no-build
```

The product targets .NET 8 and has no package dependencies. The unit suite requires no database, certificate, elevated permissions or network after restore. `dotnet test TDSAnalyzer.sln` also discovers the six integration cases. They skip locally unless `TDS_TEST_CERT` is set.

### When tests run

| [Decoder tests](.github/workflows/test.yml) trigger | Checks |
|---|---|
| Pull request | Windows and Linux build and unit tests, Linux source checks, SQL Server 2025 with SqlClient |
| Push to `main` | Windows and Linux build and unit tests, Linux source checks |
| Manual dispatch | SQL Server 2022, 2025 or both with SqlClient. JDBC is selected by default and can be disabled |

Open [Actions → Decoder tests](https://github.com/apoorvdeshmukh/TDSAnalyzer/actions/workflows/test.yml) and choose **Run workflow** for the manual matrix. There is no schedule.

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

For local tests use an isolated SQL Server 2022 or 2025 instance on `127.0.0.1` with TCP enabled. Configure a server certificate, allow optional and mandatory encryption, and support strict TLS. The account needs access to `master` and its connection row in `sys.dm_exec_connections`. Use the server's public PEM for `TDS_TEST_CERT`. The harness generates a separate proxy certificate. It leaves the certificate store, service, database schema and server settings unchanged.

On Windows, leave `TDS_TEST_PASSWORD` unset to use integrated authentication. The CI script supplies it for a disposable `tds_test` login and sets `TDS_TEST_MAJOR` to the expected server major version.

```powershell
$env:TDS_TEST_CERT = (Resolve-Path .\server.pem).Path
$env:TDS_TEST_PORT = '1433'
dotnet test tests/E2E -c Release
```

Check that six cases ran with zero skips. Each runs directly and then through an ephemeral loopback proxy with server and proxy certificate pins. The matrix is Encrypt False, True and Strict, crossed with MARS off and on. Verify actual server encryption and protocol, a streamed RPC with a following integer, concurrent readers when MARS is enabled, a 38-digit decimal, a multi-packet value and a trailing integer. Compare both live log and replay with the known expected values. The temporary directory contains sensitive plaintext during the test. It is deleted at teardown.

With `TDS_JDBC_JAR` set, the three cases without MARS also invoke [JdbcProbe.java](tests/E2E/JdbcProbe.java). The total remains six. The probe checks encryption, protocol version, a streamed prepared statement and a trailing integer directly and through the proxy. The harness checks its decoded row and both output paths. For local use set `TDS_JDBC_JAR` to an absolute Microsoft JDBC driver jar path and put a JDK 17 or later on PATH. Integrated authentication on Windows also requires the matching JDBC authentication DLL on PATH.

## Release gates and expansion

1. Keep PR checks deterministic. Require the offline suite, clean build, no unhandled exceptions and no unaccounted bytes in supported samples.
2. Review changes to the workflow, scripts, builders and assertions. Run the extended matrix manually before releases or when changing driver-specific handling. Never run untrusted pull requests on a machine with real SQL credentials.
3. Add server-specific tests for certificate rejection, TLS passthrough opacity, pooled resets, ATTENTION plus recovery, prepare/execute, TVP, large bulk copy and MARS reuse. Validate capture order as well as end results.
4. Expand transport tests to reordered and retransmitted TCP, gap reporting, PCAPNG interfaces and sequence wrap. Run deterministic truncation sweeps plus seeded randomized chunking and resource-limit checks. Reduce failures to typed test cases.
5. Track allocated bytes, throughput and maximum retained memory separately for framing, decoding, rendering and live forwarding. Benchmark repeated small commands and large results. Do not infer proxy latency from a decoder microbenchmark.

## Regression inputs and CI

See [CONTRIBUTING.md](CONTRIBUTING.md) for test examples. The [Linux source check](.github/scripts/check-sources.sh) rejects tracked `.tdscap`, `.hex`, `.pcap` and `.pcapng` files. Under `tests/` it checks allowed text file types and rejects `FromHexString` and `FromBase64String` in C# sources. Reviewers still need to inspect how inputs are constructed. Keep traces temporary. A synthetic test can cover a nonconforming message but cannot establish what SQL Server emits.

Every PR runs SqlClient against a fresh SQL Server 2025 Developer container. The job builds from the checked-out commit before generating credentials. It connects on loopback in an internal Docker network with no published ports, pins the server certificate, checks the server major version and requires six passing cases. Only the database container gets the private key. The test login has `VIEW SERVER PERFORMANCE STATE` for the connection DMV. There are no repository secrets or uploaded dumps. Verify changes to the test harness during review because a PR can modify its own assertions.

The live tests also compare ordered decoded server rows with known results for compact decimal, time, datetime2, datetimeoffset, CP1252, nulls, empty strings, money, sql_variant and, on 2025, JSON and vector. SQL Server 2022 omits only the JSON/vector query.

The [regression script](.github/scripts/sql-regression.sh) pins the SQL Server and SDK images by digest. Manual JDBC runs also use a pinned JDK and verify the driver jar checksum.

To reproduce the job on a disposable x64 Linux machine with Docker, sudo and OpenSSL, review the [SQL Server license terms](https://go.microsoft.com/fwlink/?linkid=857698) first. The script accepts them for Developer edition. It tests committed HEAD. Run `SERVER=2025 JDBC=false bash .github/scripts/sql-regression.sh`. Never commit local credentials, keys or raw live dumps.
