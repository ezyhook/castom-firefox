#!/usr/bin/env bash
set -euo pipefail
umask 077
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
[[ "$EUID" != 0 ]] || { echo 'Run as desktop user; no sudo for install.sh' >&2; exit 1; }
exec /usr/bin/python3 -B "$DIR/installer.py" "$@"
