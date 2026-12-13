# TDSAnalyzer contributor guide

- Read ARCHITECTURE.md and TESTING.md. Use .github/instructions/tds-protocol.instructions.md for wire details.
- Keep the shipping .NET 8 project package-free. Isolate test-only dependencies in tests/Unit and tests/E2E.
- Run `dotnet build TDSAnalyzer.sln -c Release` and `dotnet test tests/Unit -c Release`. For live transport changes run `dotnet test tests/E2E -c Release` with an explicitly configured local TDS_TEST_CERT. Report skips.
- Add a minimal failing test first. Assert typed values, byte consumption, adjacent data and visibility of any diagnostic. Do not use current CLI output as the only oracle.
- Keep real authentication data, server pins, keys and production captures out of Git. Use SqlValue, TdsMessageBuilder and TdsRpcBuilder for synthetic cases. Never check in dumps or encoded packets. Reproduce live cases with SQL in tests/E2E. Keep JDBC and extra server versions manual.
- Keep README, architecture, the coverage inventory, prompts and protocol instructions consistent with the code. Preserve the default tree view and opt-in timeline and exchange formats.
