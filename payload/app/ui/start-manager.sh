#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
if [[ "$EUID" == 0 ]]; then echo 'Run as normal user' >&2; exit 1; fi
if [[ "$#" == 0 ]]; then
    exec /usr/bin/python3 "$DIR/desktop_action.py" manager
fi
# Same Wayland validation as desktop shortcuts; arguments are profile and optional action.
exec /usr/bin/python3 - "$DIR" "$@" <<'PY'
import os,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from desktop_action import wayland_environment
from desktop_entries import valid_name
args=sys.argv[2:]
if not (1<=len(args)<=2 and valid_name(args[0]) and (len(args)==1 or args[1] in ('edit','status','stop'))):
    raise SystemExit('Usage: start-manager.sh [PROFILE [edit|status|stop]]')
try: env=wayland_environment()
except ValueError as e: raise SystemExit('ERROR: '+str(e))
os.execve('/usr/bin/python3',['/usr/bin/python3',str(Path(sys.argv[1])/'manager.py'),*args],env)
PY
