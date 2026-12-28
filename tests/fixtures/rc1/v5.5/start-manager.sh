#!/usr/bin/env bash
set -euo pipefail
if [[ "$EUID" == 0 ]]; then echo 'Run as normal user' >&2; exit 1; fi
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec /usr/bin/python3 "$DIR/manager.py"
