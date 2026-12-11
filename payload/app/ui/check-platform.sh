#!/usr/bin/env bash
set -u
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
FAIL=0
check() { if "$@"; then printf 'PASS: %s\n' "$*"; else printf 'FAIL: %s\n' "$*"; FAIL=1; fi; }
printf 'OS: '; if [[ -r /etc/os-release ]]; then grep '^PRETTY_NAME=' /etc/os-release; fi
printf 'Desktop=%s Session=%s Wayland=%s\n' "${XDG_CURRENT_DESKTOP:-unset}" "${XDG_SESSION_TYPE:-unset}" "${WAYLAND_DISPLAY:-unset}"
check test "$(uname -m)" = x86_64
for cmd in python3 flatpak ip ss socat curl clang bpftool systemd-run systemctl findmnt setpriv xdg-open gdbus; do
    if command -v "$cmd" >/dev/null; then echo "PASS: $cmd"; else echo "FAIL: missing $cmd"; FAIL=1; fi
done
check test "$(findmnt -n -o FSTYPE --mountpoint /sys/fs/cgroup)" = cgroup2
check test "$(findmnt -n -o FSTYPE --mountpoint /sys/fs/bpf)" = bpf
check /usr/bin/python3 -c 'import gi; gi.require_version("Gtk","4.0"); gi.require_version("Secret","1"); from gi.repository import Gtk,Secret; print("GTK4 and Libsecret")'
check /usr/bin/python3 - "$DIR" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
from desktop_action import wayland_environment
try: wayland_environment(); print('Wayland socket verified')
except ValueError as e: raise SystemExit(str(e))
PY
check /usr/bin/python3 -I "$DIR/../core/private-flatpak.py" info --user app/org.mozilla.firefox/x86_64/stable
check /usr/bin/python3 - "$DIR" <<'PY'
import sys
sys.path.insert(0,sys.argv[1]+"/../updates")
import updates
try:
    updates.ActivePaths(updates.PROJECT).require_legacy_admin()
    print("Dedicated sing-box:", updates.sb_version(updates.BIN))
except (OSError,ValueError) as exc: raise SystemExit(str(exc))
PY
if ! curl -V | grep -qw HTTP2; then echo 'FAIL: curl lacks HTTP/2'; FAIL=1; fi
printf 'Default directory handler: '; xdg-mime query default inode/directory || true
if gdbus introspect --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets >/dev/null 2>&1; then echo 'PASS: Secret Service'; else echo 'WARN: Secret Service unavailable (needed for authenticated proxies)'; fi
printf 'Installed locales:\n'; locale -a
exit "$FAIL"
