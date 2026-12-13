#!/usr/bin/env bash
# Run on a disposable Linux host with Docker. No ports published or host credentials needed.
set -euo pipefail

case "${SERVER:-2025}" in
    2025) major=17; digest=9f07099847fb885aba664fc1f1c52f7a2eea317a1ae8fd4519f7a716823f7c0e ;; # CU9-GDR1 Ubuntu 22.04
    2022) major=16; digest=aa8b3d8c1fcfbc2613c30c9f47df4cdb83cca7d1af3793809be23d9268dc8aff ;; # CU28-GDR1 Ubuntu 22.04
    *) exit 2 ;;
esac
sql=mcr.microsoft.com/mssql/server@sha256:$digest
sdk=mcr.microsoft.com/dotnet/sdk@sha256:1b955f179b02df4f0eb5fadedaa898cbe44d620a64aab52eec72c8e91d1355b5
tmp=$(mktemp -d)
name=tds-$(openssl rand -hex 8)
cleanup() {
    docker rm -fv "$name" "$name-jdk" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    docker volume rm "$name" >/dev/null 2>&1 || true
    rm -rf -- "$tmp"
}
trap cleanup EXIT

# Restore and build before there is a server or password. Only compiled outputs cross into the test run.
docker volume create "$name" >/dev/null
git archive HEAD | docker run --rm -i -v "$name:/out" -w /src "$sdk" bash -ec '
    tar xf -
    dotnet build tests/E2E -c Release
    cp -a tests/E2E/bin/Release/net8.0/. /out/
'

java_args=()
if [[ ${JDBC:-false} == true ]]; then
    jar=mssql-jdbc-12.10.0.jre11.jar
    curl -fsSL --retry 3 "https://repo.maven.apache.org/maven2/com/microsoft/sqlserver/mssql-jdbc/12.10.0.jre11/$jar" -o "$tmp/jdbc.jar"
    echo "8b80e2a3d254c26f66d479bc51d2d235f054eeb6e8394260c129bbd7fc7394a7  $tmp/jdbc.jar" | sha256sum -c -
    docker create --name "$name-jdk" eclipse-temurin@sha256:8fa8154a51eb54bcc7d2579576ed1003beeb81e1efd6b9b2e2bee92d3e42ece3 java -version >/dev/null
    docker cp "$name-jdk:/opt/java/openjdk" "$tmp/jdk"
    java_args=(-v "$tmp/jdk:/jdk:ro" -v "$tmp/jdbc.jar:/jdbc.jar:ro" -e TDS_JDBC_JAR=/jdbc.jar)
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -addext 'extendedKeyUsage=serverAuth' \
    -keyout "$tmp/key" -out "$tmp/cert" 2>/dev/null
cat > "$tmp/mssql.conf" <<'EOF'
[network]
tlscert = /etc/tds.pem
tlskey = /etc/tds.key
forceencryption = 0
EOF
chmod 644 "$tmp/cert" "$tmp/mssql.conf"
chmod 600 "$tmp/key"
sudo chown 10001:0 "$tmp/key"
MSSQL_SA_PASSWORD="Sa1!$(openssl rand -hex 24)"
TDS_TEST_PASSWORD="Test1!$(openssl rand -hex 24)"
if [[ ${GITHUB_ACTIONS:-} == true ]]; then
    echo "::add-mask::$MSSQL_SA_PASSWORD"
    echo "::add-mask::$TDS_TEST_PASSWORD"
fi
docker network create --internal "$name" >/dev/null
MSSQL_SA_PASSWORD="$MSSQL_SA_PASSWORD" docker run -d --name "$name" --network "$name" \
    -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_SA_PASSWORD \
    -v "$tmp/cert:/etc/tds.pem:ro" -v "$tmp/key:/etc/tds.key:ro" \
    -v "$tmp/mssql.conf:/var/opt/mssql/mssql.conf:ro" "$sql" >/dev/null

sqlcmd() {
    SQLCMDPASSWORD="$MSSQL_SA_PASSWORD" docker exec -i -e SQLCMDPASSWORD "$name" \
        /opt/mssql-tools18/bin/sqlcmd -S 127.0.0.1 -U sa -C -b -l 3 "$@"
}
for attempt in {1..60}; do
    if sqlcmd -Q 'SELECT @@VERSION' 2>/dev/null; then break; fi
    if [[ $attempt == 60 ]]; then
        docker logs --tail 30 "$name"
        exit 1
    fi
    sleep 2
done
sqlcmd <<EOF
CREATE LOGIN tds_test WITH PASSWORD = '$TDS_TEST_PASSWORD';
GRANT VIEW SERVER PERFORMANCE STATE TO tds_test;
GO
EOF

# Share only the isolated network namespace. The client gets the public pin and a non-admin login.
TDS_TEST_PASSWORD="$TDS_TEST_PASSWORD" docker run --rm --network "container:$name" \
    --cap-drop ALL --security-opt no-new-privileges -v "$name:/app:ro" -w /tmp \
    -v "$tmp/cert:/server.pem:ro" -e TDS_TEST_PASSWORD -e TDS_TEST_CERT=/server.pem \
    -e TDS_TEST_MAJOR="$major" "${java_args[@]}" "$sdk" bash -ec '
        export PATH="/jdk/bin:$PATH"
        dotnet vstest /app/E2E.dll --Logger:"trx;LogFileName=matrix.trx" --ResultsDirectory:/tmp/results
        grep -q "<Counters total=\"6\" executed=\"6\" passed=\"6\"" /tmp/results/matrix.trx
    '
