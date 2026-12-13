using System.Data;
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
            ServerHost = "127.0.0.1", ServerPort = port,
            ListenAddress = IPAddress.Loopback, ListenPort = 0,
            TlsIntercept = true, ServerCertFile = cert, TlsExportCertFile = FileAt("proxy.pem"),
            DumpFile = FileAt("trace"), LogFile = FileAt("trace")
        }, stop.Token);

        async Task Workload(int target, string pin)
        {
            var options = new SqlConnectionStringBuilder
            {
                DataSource = $"tcp:127.0.0.1,{target}", InitialCatalog = "master",
                IntegratedSecurity = true, Pooling = false, MultipleActiveResultSets = mars,
                ConnectTimeout = 6, ConnectRetryCount = 0, ServerCertificate = pin
            };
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
            cmd.CommandText = "SELECT @s, @n";
            cmd.Parameters.Add("@s",SqlDbType.NVarChar,-1).Value = new StringReader("STREAM_OK");
            cmd.Parameters.Add("@n",SqlDbType.Int).Value = 54321;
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
            Assert.Equal("12345678901234567890123456789012345678",reader.GetSqlDecimal(0).ToString());
            Assert.Equal(18000,reader.GetString(1).Length);
            Assert.Equal(445566,reader.GetInt32(2));
        }

        Task? running = null;
        try
        {
            await Workload(port,cert);
            running = proxy.RunAsync();
            if (running.IsCompleted) await running;
            await Workload(proxy.BoundPort,FileAt("proxy.pem"));
            string live = "";
            for (int i = 0; i < 100; i++)
            {
                await Task.Delay(40, stop.Token);
                live = File.ReadAllText(FileAt("trace_001.txt"));
                if (live.Contains("Connection closed")) break;
            }
            Assert.Contains("Connection closed",live);
            Assert.Contains("matches pinned certificate",live);
            var original = Console.Out;
            using var captured = new StringWriter();
            try
            {
                Console.SetOut(captured);
                await DumpReader.ReadDumpAsync(FileAt("trace_001.tdscap"),true,false);
            }
            finally { Console.SetOut(original); }
            foreach (var output in new[]{live,captured.ToString()})
            {
                Assert.Contains("@s nvarchar(max) = 'STREAM_OK'",output);
                Assert.Contains("@n int = 54321",output);
                Assert.Contains("| 12345678901234567890123456789012345678",output);
                Assert.Contains("445566",output);
                if (mars) Assert.Contains("[SID ",output);
                Assert.DoesNotContain("[decode error",output);
                Assert.DoesNotContain("[truncated",output);
            }
        }
        finally
        {
            stop.Cancel();
            if (running != null) await running;
            dir.Delete(recursive:true);
        }
    }
}
