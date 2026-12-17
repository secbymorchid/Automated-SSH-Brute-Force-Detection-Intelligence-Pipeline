#!/usr/bin/env bash
set -eu

# Authentication logs contain account names and source addresses.
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
if [[ ${1:-} == --report ]]; then
    if (( $# > 2 )); then
        echo "Usage: $0 --report [DATABASE]" >&2
        exit 2
    fi
    db=${2:-security_project.db}
    if [[ $db != /* ]]; then
        db=$PWD/$db
    fi
    exec sqlite3 -readonly -batch -bail -header -column "$db" < "$here/../sql/threat_hunting.sql"
fi

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    echo "Import a log with $0 [options] [LOG] or read a report with $0 --report [DATABASE]."
fi
exec python3 "$here/ingest.py" "$@"
