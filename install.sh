#!/usr/bin/env bash
set -euo pipefail
umask 077
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
[[ "$EUID" != 0 ]] || { echo 'Run as desktop user; no sudo for install.sh' >&2; exit 1; }
if [[ ! -x /usr/bin/python3 ]]; then
    printf '%s\n' 'Python 3 is required to start the installer.' \
        'Ubuntu: sudo apt install python3' \
        'Arch: sudo pacman -Syu --needed python' >&2
    exit 1
fi
exec /usr/bin/python3 -B "$DIR/installer.py" "$@"
