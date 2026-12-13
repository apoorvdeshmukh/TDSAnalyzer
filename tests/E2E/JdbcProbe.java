import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.sql.DriverManager;
import java.util.Properties;

class JdbcProbe {
    public static void main(String[] args) throws Exception {
        var options = new Properties();
        options.setProperty("databaseName", "master");
        options.setProperty("loginTimeout", "8");
        options.setProperty("socketTimeout", "12000");
        options.setProperty("encrypt", args[1]);
        String password = System.getenv("TDS_TEST_PASSWORD");
        if (password == null) {
            options.setProperty("integratedSecurity", "true");
        } else {
            options.setProperty("user", "tds_test");
            options.setProperty("password", password);
        }

        Path pin = Path.of(args[2]);
        if ("Strict".equals(args[1])) {
            options.setProperty("serverCertificate", pin.toString());
        } else if ("True".equals(args[1])) {
            var store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            try (var input = Files.newInputStream(pin)) {
                store.setCertificateEntry("server", CertificateFactory.getInstance("X.509").generateCertificate(input));
            }
            Path file = Path.of(args[3], "trust.p12");
            try (var output = Files.newOutputStream(file)) {
                store.store(output, "local-test".toCharArray());
            }
            options.setProperty("trustStore", file.toString());
            options.setProperty("trustStorePassword", "local-test");
            options.setProperty("hostNameInCertificate", "localhost");
        }

        String url = "jdbc:sqlserver://127.0.0.1:" + Integer.parseInt(args[0]);
        try (var db = DriverManager.getConnection(url, options);
             var statement = db.createStatement();
             var query = db.prepareStatement("SELECT ? AS streamed, ? AS tail")) {
            try (var status = statement.executeQuery(
                    "SELECT encrypt_option, protocol_version FROM sys.dm_exec_connections WHERE session_id=@@SPID")) {
                if (!status.next() || status.getBoolean(1) != !"False".equals(args[1])
                        || status.getInt(2) != ("Strict".equals(args[1]) ? 0x08000000 : 0x74000004))
                    throw new AssertionError("Unexpected transport");
            }
            query.setNCharacterStream(1, new StringReader("JDBC_STREAM_OK"));
            query.setInt(2, 654321);
            try (var rows = query.executeQuery()) {
                if (!rows.next() || !"JDBC_STREAM_OK".equals(rows.getString(1)) || rows.getInt(2) != 654321)
                    throw new AssertionError("Unexpected result");
            }
        }
    }
}
