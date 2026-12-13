#!/usr/bin/env bash
set -euo pipefail

while IFS= read -r -d '' file; do
    case "${file,,}" in
        *.tdscap|*.hex|*.pcap|*.pcapng)
            echo "Replace capture files with a builder case or live SQL query."
            exit 1 ;;
        tests/*)
            case "$file" in
                *.cs|*.csproj|*.java|*.md) ;;
                *) echo "Unexpected file under tests. Use source-based tests."; exit 1 ;;
            esac
            if [[ -L "$file" ]] || ! grep -Iq . "$file"; then
                echo "Tests must be nonempty text files."
                exit 1
            fi ;;
    esac
done < <(git ls-files -z)

if git grep -n -E 'FromHexString|FromBase64String' -- 'tests/*.cs'; then
    echo "Use typed test data instead of opaque byte strings."
    exit 1
fi
