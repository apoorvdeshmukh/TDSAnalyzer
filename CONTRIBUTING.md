# Testing a decoder change

Install the .NET 8 SDK, then run `dotnet test tests/Unit -c Release`. No database is needed for these tests.

Use a small example in `tests/Unit/DecoderTests.cs`. The helpers write the wire data from SQL values. This example checks that a negative decimal leaves the next column aligned.

```csharp
[Fact]
public void NegativeDecimalWithTail()
{
    var packet = Decode(Result(("amount", Decimal(-123, 9, 2)), ("tail", Int(42))));
    Assert.Equal(new[] { "-1.23", "42" }, packet.Tokens[1].Values);
    Assert.Equal(packet.Payload.Length, packet.Tokens.Sum(t => t.Length));
}
```

`Decimal` takes the unscaled integer, precision and scale. For an RPC, use `new TdsRpcBuilder().Call("p").Parameter("@s", NVarCharMax("hello")).Parameter("@i", Int(42)).Build()`. For a token boundary, add `.Done(0)` after the token and check the offset and count. Keep wire constants in `SqlValue.cs` and `TdsMessageBuilder.cs` independent of production code. Cite the relevant MS-TDS section when adding an encoding.

For a real server regression, add a deterministic read-only query to `tests/E2E/SqlTests.cs`. Check both driver results and the decoded server rows in `VerifyRows`. Use synthetic values. CI generates fresh traffic for each PR. Do not submit captures, hex, credentials or endpoints.

Describe the observed problem, the expected value and the commands you ran. See [TESTING.md](TESTING.md) for the coverage inventory, local TLS setup and manual compatibility checks.
