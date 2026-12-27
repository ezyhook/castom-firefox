#!/usr/bin/env python3
"""Offline LibreWolf/Glycin diagnostic. Never changes the managed deployment.

The experimental portal is not a production permission policy. The browser
loads only about:blank in a disposable profile; no host bus is forwarded.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape

APP = "io.gitlab.librewolf-community"
REF = f"app/{APP}/x86_64/stable"
PORTAL = "org.freedesktop.portal.Flatpak"
DBUS = "org.freedesktop.DBus"
PORTAL_PATHS = (
    "/usr/libexec/flatpak-portal",
    "/usr/lib/flatpak/flatpak-portal",
    "/usr/libexec/flatpak/flatpak-portal",
    "/usr/lib/flatpak-portal",
)


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def netns():
    return os.readlink("/proc/self/ns/net")


def command(*args, timeout=15):
    return subprocess.check_output(args, text=True, timeout=timeout).strip()


def bus_call(method, *args):
    return command(
        "/usr/bin/gdbus", "call", "--session", "--dest", DBUS,
        "--object-path", "/org/freedesktop/DBus", "--method",
        f"{DBUS}.{method}", *args, timeout=3,
    )


def bus_config(socket_path):
    # No includes, service directories, activation helpers, TCP transports
    # or forwarding. Only the private daemon and explicitly started portal.
    return f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={escape(str(socket_path))}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow own="{PORTAL}"/>
  </policy>
</busconfig>
"""


def wait_for(predicate, service, label):
    for _ in range(50):
        need(service.poll() is None, f"{label} exited early: {service.poll()}")
        try:
            if predicate():
                return
        except (OSError, subprocess.SubprocessError):
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{label} not ready")


def stop(service):
    if service is not None and service.poll() is None:
        service.terminate()
        try:
            service.wait(timeout=3)
        except subprocess.TimeoutExpired:
            service.kill()
            service.wait(timeout=3)


# Verify the portal's *actual* child sandbox before starting the browser.
# In particular, do not accept a session rooted in the ordinary Flatpak store.
INNER = r'''
set -eu
fail() { echo "FAIL: $*" >&2; exit 1; }
[ "$(readlink /proc/self/ns/net)" != "$PROBE_HOST_NETNS" ] || fail "host NetNS"
[ "$(readlink /proc/self/ns/net)" != "$PROBE_PORTAL_NETNS" ] || fail "browser did not unshare network"
interfaces=$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d '[:blank:]')
[ "$interfaces" = lo ] || fail "unexpected browser interfaces"
[ ! -S /run/dbus/system_bus_socket ] || fail "system bus socket visible"
[ "$(sed -n 's/^app-path=//p' /.flatpak-info)" = "$PROBE_APP_PATH" ] || fail "wrong app store"
[ "$(sed -n 's/^runtime-path=//p' /.flatpak-info)" = "$PROBE_RUNTIME_PATH" ] || fail "wrong runtime store"
command -v gdbus >/dev/null || fail "gdbus missing in runtime"
id=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.GetId)
[ "$id" = "$PROBE_BUS_ID" ] || fail "wrong D-Bus daemon"
for name in org.freedesktop.portal.Desktop org.freedesktop.Flatpak org.freedesktop.portal.Documents; do
    owner=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.NameHasOwner "$name")
    [ "$owner" = '(false,)' ] || fail "unexpected service: $name"
done
echo "PASS: browser sandbox offline, independent deployment, private bus identity"

flatpak-spawn --sandbox --no-network --watch-bus --directory=/ /bin/sh -eu -c '
    [ "$(readlink /proc/self/ns/net)" != "$1" ]
    [ "$(readlink /proc/self/ns/net)" != "$2" ]
    [ "$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d "[:blank:]")" = lo ]
    [ "$(sed -n "s/^app-path=//p" /.flatpak-info)" = "$3" ]
    [ "$(sed -n "s/^runtime-path=//p" /.flatpak-info)" = "$4" ]
    [ ! -S /run/dbus/system_bus_socket ]
    [ ! -S "${XDG_RUNTIME_DIR}/bus" ]
    [ "$(readlink /proc/self/ns/net)" != "$5" ]
    [ ! -e "$6/librewolf" ]
    echo "PASS: portal spawned a separate offline sandbox from the private store"
' sh "$PROBE_HOST_NETNS" "$(readlink /proc/self/ns/net)" "$PROBE_APP_PATH" "$PROBE_RUNTIME_PATH" "$PROBE_PORTAL_NETNS" "$HOME"

echo "CHECK: starting LibreWolf Wayland window (about:blank only, 30 seconds)"
exec /app/bin/librewolf --no-remote --new-instance --profile "$HOME/librewolf" about:blank
'''


def verify_result(output, returncode, portal_log):
    need("PASS: portal spawned a separate offline sandbox from the private store"
         in output, "portal child proof missing")
    need(returncode == 124, "browser did not survive the observation window")
    need("Gtk:ERROR:" not in output and "Bail out!" not in output,
         "GTK fatal error still present")
    # A timeout alone is not evidence that Glycin used a sandbox.
    starts = [line for line in portal_log.splitlines()
              if "Starting:" in line and "glycin-" in line]
    need(any("--sandbox" in line and "--unshare=network" in line
             for line in starts), "Glycin sandbox launch not confirmed in portal log")


def inside(work, busdir, store, app_path, runtime_path, host_netns):
    need(os.getuid() != 0 and os.getpid() == 1, "expected unprivileged PID namespace init")
    portal_ns = netns()
    need(portal_ns != host_netns, "not an offline network namespace")
    # /proc/net reflects this namespace even if the sysfs mount is shared.
    names = {line.split(":")[0].strip() for line in
             Path("/proc/net/dev").read_text().splitlines()[2:]}
    need(names == {"lo"}, f"unexpected network interfaces: {names}")
    need(os.environ.get("FLATPAK_USER_DIR") == str(store), "wrong private store")
    need(not os.environ.get("GLYCIN_DISABLE_SANDBOX"), "Glycin sandbox override set")
    need(os.environ.get("DBUS_SESSION_BUS_ADDRESS") == f"unix:path={busdir / 'bus'}",
         "unexpected session bus address")
    need(not (busdir / "bus").exists(), "unexpected existing bus")
    need(not (busdir / "system-absent").exists(), "unexpected system bus")
    portal_bin = next((p for p in PORTAL_PATHS if os.access(p, os.X_OK)), None)
    need(portal_bin, "host flatpak-portal binary not found")

    config = work / "bus.conf"
    config.write_text(bus_config(busdir / "bus"))
    daemon = portal = None
    portal_log = work / "portal.log"
    browser_log = work / "browser.log"
    print(f"PASS: disposable portal NetNS {portal_ns} (host {host_netns})", flush=True)
    try:
        with portal_log.open("w") as log:
            daemon = subprocess.Popen(
                ["/usr/bin/dbus-daemon", "--nofork", f"--config-file={config}"],
                stdout=log, stderr=subprocess.STDOUT,
            )
            wait_for(lambda: (busdir / "bus").is_socket(), daemon, "private D-Bus")
            initial_names = bus_call("ListNames")
            need(re.fullmatch(r"\(\[.*\],\)", initial_names) is not None,
                 "unexpected D-Bus ListNames output")
            names = re.findall(r"'([^']+)'", initial_names)
            need(all(name == DBUS or name.startswith(":") for name in names),
                 f"unexpected initial services: {initial_names}")
            activatable = bus_call("ListActivatableNames")
            need(set(re.findall(r"'([^']+)'", activatable)) <= {DBUS},
                 f"unexpected activatable services: {activatable}")
            bus_id = bus_call("GetId")
            print("PASS: new private session bus, no desktop services", flush=True)
            portal = subprocess.Popen(
                [portal_bin, "--verbose", "--no-idle-exit"],
                stdout=log, stderr=subprocess.STDOUT,
            )
            wait_for(lambda: bus_call("NameHasOwner", PORTAL) == "(true,)",
                     portal, "local Flatpak Portal")
            need(os.readlink(f"/proc/{portal.pid}/ns/net") == portal_ns,
                 "portal escaped the disposable NetNS")
            print("PASS: local Flatpak Portal owns its name inside offline NetNS", flush=True)
            profile = work / "profile"
            args = [
                "/usr/bin/flatpak", "run", "--user", "--sandbox",
                "--unshare=network", "--unshare=ipc", "--session-bus",
                f"--talk-name={PORTAL}", "--no-a11y-bus", "--nosocket=session-bus",
                "--nosocket=system-bus", "--nosocket=x11", "--nosocket=fallback-x11",
                "--nosocket=pulseaudio", "--nosocket=pcsc", "--nosocket=cups",
                "--socket=wayland", "--device=dri", "--nofilesystem=host:reset",
                f"--filesystem={profile}:rw",
                f"--env=HOME={profile}",
                f"--env=XDG_CONFIG_HOME={profile / '.config'}",
                f"--env=XDG_CACHE_HOME={profile / '.cache'}",
                f"--env=XDG_DATA_HOME={profile / '.local/share'}",
                f"--env=XDG_STATE_HOME={profile / '.local/state'}",
                f"--env=TMPDIR={profile / '.cache/tmp'}",
                "--env=MOZ_ENABLE_WAYLAND=1", "--env=GDK_BACKEND=wayland",
                "--env=DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent/system_bus",
                "--env=LC_ALL=C.UTF-8", "--env=LANG=C.UTF-8",
                f"--env=PROBE_HOST_NETNS={host_netns}",
                f"--env=PROBE_PORTAL_NETNS={portal_ns}",
                f"--env=PROBE_APP_PATH={app_path}",
                f"--env=PROBE_RUNTIME_PATH={runtime_path}",
                f"--env=PROBE_BUS_ID={bus_id}",
                "--command=sh", f"--cwd={profile}", REF, "-c", INNER,
            ]
            # Capture only the disposable browser's output. No existing profile
            # or proxy configuration is used. PID namespace destruction reaps
            # every process, including any portal-spawned descendants.
            with browser_log.open("w") as out:
                result = subprocess.run(
                    ["/usr/bin/timeout", "--kill-after=3s", "30s", *args],
                    stdout=out, stderr=subprocess.STDOUT, timeout=40,
                )
            output = browser_log.read_text(errors="replace")
            print(output, end="", flush=True)
            print(f"RESULT: wayland exit={result.returncode}", flush=True)
            verify_result(output, result.returncode, portal_log.read_text(errors="replace"))
            print("PASS: local portal launched sandboxed Glycin; Wayland survived 30 seconds")
            print("NOTE: operator must confirm the LibreWolf window was visible; not production acceptance.")
    finally:
        stop(portal)
        stop(daemon)
        print("========== LOCAL PORTAL LOG ==========", flush=True)
        if portal_log.exists():
            print(portal_log.read_text(errors="replace")[-20000:], end="", flush=True)


def outer(root):
    need(os.getuid() != 0, "run as the desktop user, not sudo")
    runtime = Path(os.environ["XDG_RUNTIME_DIR"]).resolve(strict=True)
    display = os.environ.get("WAYLAND_DISPLAY", "")
    need(os.environ.get("XDG_SESSION_TYPE") == "wayland" and display
         and (runtime / display).is_socket(), "active Wayland session required")
    root = root.resolve(strict=True)
    fp = root / "app/core/private-flatpak.py"
    subprocess.run([sys.executable, "-I", "-B", str(fp), "verify-browser", "librewolf"],
                   check=True, timeout=45)
    store = Path(command(sys.executable, "-I", "-B", str(fp), "store-path"))
    app = Path(command(sys.executable, "-I", "-B", str(fp), "info", "--user",
                       "--show-location", REF)) / "files"
    runtime_ref = command(sys.executable, "-I", "-B", str(fp), "info", "--user",
                          "--show-runtime", REF).removeprefix("runtime/")
    runtime_path = Path(command(sys.executable, "-I", "-B", str(fp), "info", "--user",
                                "--show-location", "runtime/" + runtime_ref)) / "files"
    need(app.is_relative_to(store) and runtime_path.is_relative_to(store),
         "app or runtime outside the verified store")
    with tempfile.TemporaryDirectory(prefix=".lw-portal-", dir=root / "data") as tmp, \
         tempfile.TemporaryDirectory(prefix="cf-lw-", dir=runtime) as bus:
        work, busdir = Path(tmp), Path(bus)
        profile = work / "profile"
        hosthome = work / "host-home"
        for home in (profile, hosthome):
            for name in (".config", ".cache/tmp", ".local/share", ".local/state", "librewolf"):
                (home / name).mkdir(mode=0o700, parents=True, exist_ok=True)
        # Keep Flatpak's own cache/default app data disposable too. The explicit
        # private installation remains the only source of the app and runtime.
        env = {
            "PATH": "/usr/bin:/bin", "HOME": str(hosthome),
            "XDG_DATA_HOME": str(hosthome / ".local/share"),
            "XDG_CONFIG_HOME": str(hosthome / ".config"),
            "XDG_CACHE_HOME": str(hosthome / ".cache"),
            "XDG_STATE_HOME": str(hosthome / ".local/state"),
            "XDG_RUNTIME_DIR": str(runtime), "XDG_SESSION_TYPE": "wayland",
            "WAYLAND_DISPLAY": display, "LANG": "C.UTF-8",
            "FLATPAK_USER_DIR": str(store),
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={busdir / 'bus'}",
            "DBUS_SYSTEM_BUS_ADDRESS": f"unix:path={busdir / 'system-absent'}",
        }
        print("CHECK: one offline Wayland launch; close no existing profile.", flush=True)
        subprocess.run(["sudo", "-v"], check=True)
        # Root only creates namespaces and immediately drops to the desktop
        # identity. The Python script and every helper run unprivileged.
        subprocess.run([
            "sudo", "-n", "/usr/bin/unshare", "--net", "--pid", "--fork",
            "--mount-proc", "--kill-child=SIGKILL", "--",
            "/usr/bin/setpriv", f"--reuid={os.getuid()}", f"--regid={os.getgid()}",
            "--init-groups", "--inh-caps=-all", "--ambient-caps=-all",
            "/usr/bin/env", "-i", *(f"{k}={v}" for k, v in env.items()),
            "/usr/bin/python3", "-I", "-B", str(Path(__file__).resolve()), "--inside",
            str(work), str(busdir), str(store), str(app), str(runtime_path), netns(),
        ], check=True)
    print("PASS: disposable namespace and temporary directories removed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", nargs="?", type=Path)
    parser.add_argument("--inside", nargs=6, metavar="INTERNAL")
    args = parser.parse_args()
    if args.inside:
        *paths, host = args.inside
        inside(*(Path(p) for p in paths), host)
    else:
        need(args.project is not None, "specify the installed project root")
        outer(args.project)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, KeyError, subprocess.SubprocessError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
