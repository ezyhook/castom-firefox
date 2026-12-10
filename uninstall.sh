#!/usr/bin/env bash
# Reversible deactivation only: never erase data or the independent Flatpak.
set -euo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec "$DIR/install.sh" --deactivate "$@"
