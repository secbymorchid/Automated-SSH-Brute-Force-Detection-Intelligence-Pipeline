#!/usr/bin/env bash
set -eu

# Authentication logs contain account names and source addresses.
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$here/ingest.py" "$@"
