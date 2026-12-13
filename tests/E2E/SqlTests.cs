using System.Buffers.Binary;
using System.Data;
using System.Diagnostics;
using TDSAnalyzer.Tds;
using System.Net;
using Microsoft.Data.SqlClient;
using TDSAnalyzer.Proxy;
using Xunit;

namespace TDSAnalyzer.Tests;

public sealed class LocalSqlAttribute : TheoryAttribute
{
    public LocalSqlAttribute()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TDS_TEST_CERT")))
            Skip = "Set TDS_TEST_CERT to the local SQL Server public certificate to opt in.";
    }
}

public class SqlTests
{
    [LocalSql]
    [InlineData("False", false)]
    [InlineData("True", false)]
    [InlineData("Strict", false)]
    [InlineData("False", true)]
    [InlineData("True", true)]
    [InlineData("Strict", true)]
    public async Task RoundTrip(string encryption, bool mars)
    {
        var dir = Directory.CreateTempSubdirectory("TdsTests-");
        string FileAt(string name) => Path.Combine(dir.FullName, name);
        string cert = Environment.GetEnvironmentVariable("TDS_TEST_CERT")!;
        int port = int.Parse(Environment.GetEnvironmentVariable("TDS_TEST_PORT") ?? "1433");
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var proxy = new TdsProxy(new ProxyOptions
        {
            ServerHost = "127.0.0.1",
            ServerPort = port,
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            TlsIntercept = true,
            ServerCertFile = cert,
            TlsExportCertFile = FileAt("proxy.pem"),
            DumpFile = FileAt("trace"),
            LogFile = FileAt("trace")
        }, stop.Token);

        string? password = Environment.GetEnvironmentVariable("TDS_TEST_PASSWORD");
        bool modern = false;
        async Task Workload(int target, string pin)
        {
            var options = new SqlConnectionStringBuilder
            {
                DataSource = $"tcp:127.0.0.1,{target}",
                InitialCatalog = "master",
                IntegratedSecurity = password == null,
                Pooling = false,
                MultipleActiveResultSets = mars,
                ConnectTimeout = 6,
                ConnectRetryCount = 0,
                ServerCertificate = pin
            };
            if (password != null)
            {
                options.UserID = "tds_test";
                options.Password = password;
            }
            options["Encrypt"] = encryption;
            using var db = new SqlConnection(options.ConnectionString);
            await db.OpenAsync(stop.Token);
            using var cmd = db.CreateCommand();
            cmd.CommandTimeout = 6;
            cmd.CommandText = "SELECT TOP (1) encrypt_option,protocol_version FROM sys.dm_exec_connections WHERE session_id=@@SPID ORDER BY protocol_version DESC";
            using (var r = await cmd.ExecuteReaderAsync(stop.Token))
            {
                Assert.True(r.Read());
                Assert.Equal(encryption != "False", bool.Parse(r.GetString(0)));
                Assert.Equal(encryption == "Strict" ? 0x08000000 : 0x74000004, r.GetInt32(1));
            }
            int major = Version.Parse(db.ServerVersion).Major;
            if (Environment.GetEnvironmentVariable("TDS_TEST_MAJOR") is string expected)
                Assert.Equal(int.Parse(expected), major);
            modern = major >= 17;
            cmd.CommandText = """
                SELECT CAST(1 AS decimal(38,0)), 112233;
                SELECT CAST('2024-01-01T05:30:00+05:30' AS datetimeoffset(0)),
                       CAST(N'é' COLLATE SQL_Latin1_General_CP1_CI_AS AS varchar(10));
                SELECT CAST(NULL AS int), N'NULL', N'', CAST(0.0100 AS decimal(12,4)), CAST(12.3456 AS money);
                SELECT CAST('12:34:56.1234567' AS time(7)), CAST('2026-01-01T12:34:56.1234567' AS datetime2(7));
                SELECT CAST(17 AS sql_variant), 777777;
                """;
            if (modern)
                cmd.CommandText += """SELECT CAST(N'{"a":42}' AS json), CAST('[1,2,3]' AS vector(3));""";
            using (var r = await cmd.ExecuteReaderAsync(stop.Token))
            {
                Assert.True(r.Read());
                Assert.Equal(1m, r.GetDecimal(0));
                Assert.Equal(112233, r.GetInt32(1));
                Assert.True(r.NextResult() && r.Read());
                Assert.True(new DateTimeOffset(2024, 1, 1, 5, 30, 0, TimeSpan.FromMinutes(330)).EqualsExact(r.GetDateTimeOffset(0)));
                Assert.Equal("é", r.GetString(1));
                Assert.True(r.NextResult() && r.Read());
                Assert.True(r.IsDBNull(0));
                Assert.Equal("NULL", r.GetString(1));
                Assert.Equal("", r.GetString(2));
                Assert.Equal(0.0100m, r.GetDecimal(3));
                Assert.Equal(12.3456m, r.GetDecimal(4));
                Assert.True(r.NextResult() && r.Read());
                var clock = new TimeSpan(12, 34, 56).Add(TimeSpan.FromTicks(1234567));
                Assert.Equal(clock, r.GetTimeSpan(0));
                Assert.Equal(new DateTime(2026, 1, 1) + clock, r.GetDateTime(1));
                Assert.True(r.NextResult() && r.Read());
                Assert.Equal(17, r.GetValue(0));
                Assert.Equal(777777, r.GetInt32(1));
                if (modern)
                {
                    Assert.True(r.NextResult() && r.Read());
                    Assert.Equal("""{"a":42}""", r.GetString(0));
                    Assert.False(r.IsDBNull(1));
                }
                Assert.False(r.NextResult());
            }
            cmd.CommandText = "SELECT @s, @n";
            cmd.Parameters.Add("@s", SqlDbType.NVarChar, -1).Value = new StringReader("STREAM_OK");
            cmd.Parameters.Add("@n", SqlDbType.Int).Value = 54321;
            using (var r = await cmd.ExecuteReaderAsync(stop.Token))
            {
                Assert.True(r.Read());
                Assert.Equal("STREAM_OK", r.GetString(0));
                Assert.Equal(54321, r.GetInt32(1));
            }
            cmd.Parameters.Clear();
            cmd.CommandText = "SELECT CAST(12345678901234567890123456789012345678 AS decimal(38,0)), REPLICATE(CAST(N'Z' AS nvarchar(max)),18000), 445566";
            using var reader = await cmd.ExecuteReaderAsync(stop.Token);
            if (mars)
            {
                using var other = new SqlCommand("SELECT 876543", db);
                Assert.Equal(876543, await other.ExecuteScalarAsync(stop.Token));
            }
            Assert.True(reader.Read());
            Assert.Equal("12345678901234567890123456789012345678", reader.GetSqlDecimal(0).ToString());
            Assert.Equal(18000, reader.GetString(1).Length);
            Assert.Equal(445566, reader.GetInt32(2));
        }

        async Task CheckTrace(string trace, bool jdbc)
        {
            string live = "";
            for (int i = 0; i < 100; i++)
            {
                await Task.Delay(40, stop.Token);
                live = File.ReadAllText(FileAt(trace + ".txt"));
                if (live.Contains("Connection closed")) break;
            }
            Assert.Contains("Connection closed", live);
            Assert.Contains("matches pinned certificate", live);
            VerifyRows(FileAt(trace + ".tdscap"), modern, jdbc);
            var original = Console.Out;
            using var captured = new StringWriter();
            try
            {
                Console.SetOut(captured);
                await DumpReader.ReadDumpAsync(FileAt(trace + ".tdscap"), true, false);
            }
            finally { Console.SetOut(original); }
            foreach (var output in new[] { live, captured.ToString() })
            {
                Assert.DoesNotContain("[decode error", output);
                Assert.DoesNotContain("[truncated", output);
                if (jdbc)
                {
                    Assert.Contains("JDBC_STREAM_OK", output);
                    Assert.Contains("654321", output);
                    continue;
                }
                Assert.Contains("@s nvarchar(max) = 'STREAM_OK'", output);
                Assert.Contains("@n int = 54321", output);
                Assert.Contains("| 12345678901234567890123456789012345678", output);
                Assert.Contains("445566", output);
                if (mars) Assert.Contains("[SID ", output);
            }
        }

        Task? running = null;
        try
        {
            await Workload(port, cert);
            running = proxy.RunAsync();
            if (running.IsCompleted) await running;
            await Workload(proxy.BoundPort, FileAt("proxy.pem"));
            await CheckTrace("trace_001", jdbc: false);
            if (!mars && Environment.GetEnvironmentVariable("TDS_JDBC_JAR") is string jar)
            {
                await RunJdbc(port, cert);
                await RunJdbc(proxy.BoundPort, FileAt("proxy.pem"));
                await CheckTrace("trace_002", jdbc: true);

                async Task RunJdbc(int target, string pin)
                {
                    var start = new ProcessStartInfo("java")
                    {
                        UseShellExecute = false,
                        RedirectStandardError = true,
                        ArgumentList = { "-cp", jar, Path.Combine(AppContext.BaseDirectory, "JdbcProbe.java"),
                            target.ToString(), encryption, pin, dir.FullName }
                    };
                    using var process = Process.Start(start)!;
                    using var registration = stop.Token.Register(() => { if (!process.HasExited) process.Kill(true); });
                    var error = await process.StandardError.ReadToEndAsync(stop.Token);
                    await process.WaitForExitAsync(stop.Token);
                    Assert.True(process.ExitCode == 0, error);
                }
            }
        }
        finally
        {
            stop.Cancel();
            if (running != null) await running;
            dir.Delete(recursive: true);
        }
    }

    private static void VerifyRows(string path, bool modern, bool jdbc)
    {
        var decoder = new TraceDecoder();
        var rows = new List<string?[]>();
        using var file = File.OpenRead(path);
        var header = new byte[13];
        while (file.Position < file.Length)
        {
            file.ReadExactly(header);
            int length = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(9));
            Assert.InRange(length, 1, 16 * 1024 * 1024);
            byte[] chunk = new byte[length];
            file.ReadExactly(chunk);
            if (header[8] != 1) continue;
            foreach (var packet in decoder.Feed(chunk, 0, length))
                foreach (var token in packet.Tokens)
                    if (token.Values != null) rows.Add(token.Values.ToArray());
        }
        Assert.Empty(decoder.Finish());
        if (jdbc)
        {
            Assert.Contains(rows, row => row.SequenceEqual(new[] { "JDBC_STREAM_OK", "654321" }));
            return;
        }
        int index = 1; // First row reports encryption and protocol version.
        void Next(params string?[] values) => Assert.Equal(values, rows[index++]);
        Next("1", "112233");
        Next("2024-01-01 05:30:00 +05:30", "é");
        Next(null, "NULL", "", "0.0100", "12.3456");
        Next("12:34:56.1234567", "2026-01-01 12:34:56.1234567");
        Next("17", "777777");
        if (modern) Next("""{"a":42}""", "[1, 2, 3]");
        Next("STREAM_OK", "54321");
        Assert.Contains(rows, row => row.Length == 3 && row[0] == "12345678901234567890123456789012345678"
            && row[2] == "445566");
    }
}
