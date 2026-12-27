#!/usr/bin/python3 -I
"""Private, guarded Flatpak Portal for managed LibreWolf Wayland sessions.

The stock portal supplies the Flatpak Spawn protocol and fd lifecycle. Its
FLATPAK executable is replaced by this fail-closed, exact-argv guard. No
desktop bus, arbitrary command, host filesystem permission or network share
is forwarded to the decoder.
"""
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
import time
from xml.sax.saxutils import escape

APP = "io.gitlab.librewolf-community/x86_64/stable"
PORTAL = "org.freedesktop.portal.Flatpak"
DBUS = "org.freedesktop.DBus"
FLATPAK = "/usr/bin/flatpak"
HERE = Path(__file__).resolve().parent
PORTALS = ("/usr/libexec/flatpak-portal", "/usr/lib/flatpak/flatpak-portal",
           "/usr/libexec/flatpak/flatpak-portal", "/usr/lib/flatpak-portal")
LOADERS = frozenset(("glycin-image-rs", "glycin-svg"))
DENIED = 126


def need(ok, message):
    if not ok:
        raise ValueError(message)


def netns():
    return os.readlink("/proc/self/ns/net")


def runtime_directory(value):
    p = Path(value)
    need(re.fullmatch(r"/run/castom-firefox-lw-[0-9a-f]{24}", str(p)),
         "missing generation-specific LibreWolf runtime directory")
    s = p.lstat()
    need(p.resolve() == p and stat.S_ISDIR(s.st_mode)
         and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700,
         "unsafe LibreWolf runtime directory")
    return p


def bus_config(path):
    # No service activation, no forwarding. Calls other than the two Spawn
    # operations and read-only interface discovery are denied to the portal.
    return f"""<busconfig>
  <type>session</type>
  <listen>unix:path={escape(str(path))}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <deny send_type="method_call"/>
    <allow own="{PORTAL}"/>
    <allow send_destination="{DBUS}"/>
    <allow send_destination="{PORTAL}" send_interface="{PORTAL}" send_member="Spawn"/>
    <allow send_destination="{PORTAL}" send_interface="{PORTAL}" send_member="SpawnSignal"/>
    <allow send_destination="{PORTAL}" send_interface="org.freedesktop.DBus.Properties" send_member="Get"/>
    <allow send_destination="{PORTAL}" send_interface="org.freedesktop.DBus.Properties" send_member="GetAll"/>
    <allow send_destination="{PORTAL}" send_interface="org.freedesktop.DBus.Introspectable" send_member="Introspect"/>
    <allow send_type="method_return" send_requested_reply="true"/>
    <allow send_type="error" send_requested_reply="true"/>
    <allow send_type="signal"/>
    <allow receive_sender="*"/>
  </policy>
</busconfig>
"""


def output(args, env=None, timeout=8):
    return subprocess.check_output(args, env=env, text=True, timeout=timeout).strip()


def bus(method, *args, env):
    return output(["/usr/bin/gdbus", "call", "--session", "--dest", DBUS,
                   "--object-path", "/org/freedesktop/DBus", "--method",
                   DBUS + "." + method, *args], env=env, timeout=3)


def private_info(*args):
    return output([sys.executable, "-I", str(HERE / "private-flatpak.py"), *args])


def context():
    private_info("verify-browser", "librewolf")
    store = Path(private_info("store-path"))
    app = Path(private_info("info", "--user", "--show-location", "app/" + APP))
    runtime = private_info("info", "--user", "--show-runtime", "app/" + APP)
    runtime = runtime.removeprefix("runtime/")
    match = re.fullmatch(r"org\.freedesktop\.Platform/x86_64/([A-Za-z0-9._-]+)", runtime)
    need(match, "unsupported LibreWolf runtime")
    rt = Path(private_info("info", "--user", "--show-location", "runtime/" + runtime))
    need(app.parent == store / "app" / APP
         and rt.parent == store / "runtime" / runtime
         and all(p.resolve() == p and re.fullmatch(r"[a-f0-9]{64}", p.name)
                 and (p / "files").is_dir() for p in (app, rt)), "unexpected deployment")
    expected = os.environ.get("CASTOM_EXPECTED_NETNS")
    need(expected == netns() and expected != os.environ.get("CASTOM_HOST_NETNS"),
         "portal outside managed namespace")
    return dict(store=str(store), app=app.name, runtime=rt.name,
                version=match[1], netns=expected)


def parse_spawn(args, c):
    """Match the observed Flatpak 1.18 Spawn argv, rejecting every extra flag."""
    prefix = ["run", "--sandbox"]
    need(args[:2] == prefix and len(args) >= 10, "missing sandbox")
    need(args[2] in ("--unshare=network", "--share=network"), "invalid network option")
    expected = ["--runtime=org.freedesktop.Platform", "--runtime-version=" + c["version"],
                "--commit=" + c["app"], "--runtime-commit=" + c["runtime"],
                "--cwd=/"]
    need(args[3:8] == expected, "deployment or options mismatch")
    if args[8:] == ["--command=/bin/sh", APP, "-c", "exit 61"]:
        # This command can never execute; it attests the portal uses our guard.
        return None
    need(len(args) == 14 and args[8:10] == ["--command=prlimit", APP],
         "only Glycin prlimit commands permitted")
    limit, loader, option, fd = args[10:]
    need(re.fullmatch(r"--as=[1-9][0-9]{0,18}", limit)
         and int(limit[5:]) <= 2**63 - 1, "invalid decoder address space limit")
    need(loader.startswith("/usr/libexec/glycin-loaders/2+/")
         and loader.removeprefix("/usr/libexec/glycin-loaders/2+/") in LOADERS,
         "unsupported image decoder")
    need(option == "--dbus-fd" and re.fullmatch(r"[1-9][0-9]{0,8}", fd)
         and int(fd) >= 3, "invalid decoder socket descriptor")
    return limit, loader, int(fd)


def decoder_command(c, decoded):
    limit, loader, fd = decoded
    return [FLATPAK, "run", "--user", "--sandbox", "--unshare=network",
            "--unshare=ipc", "--no-session-bus", "--no-a11y-bus",
            "--nosocket=session-bus", "--nosocket=system-bus", "--nosocket=wayland",
            "--nosocket=x11", "--nosocket=fallback-x11", "--nosocket=pulseaudio",
            "--nosocket=pcsc", "--nosocket=cups", "--nofilesystem=host:reset",
            "--runtime=org.freedesktop.Platform", "--runtime-version=" + c["version"],
            "--commit=" + c["app"], "--runtime-commit=" + c["runtime"],
            "--cwd=/", "--command=prlimit", APP, limit, loader, "--dbus-fd", str(fd)]


def validate_socket(fd):
    with socket.socket(fileno=os.dup(fd)) as peer:
        need(peer.family == socket.AF_UNIX
             and peer.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM,
             "decoder fd is not a Unix stream socket")
        peer.getpeername()


def clean_env(directory, c):
    home = directory / "loader-home"
    return dict(PATH="/usr/bin:/bin", HOME=str(home), LANG="C.UTF-8",
                XDG_RUNTIME_DIR=os.environ["XDG_RUNTIME_DIR"],
                XDG_CONFIG_HOME=str(home / ".config"), XDG_CACHE_HOME=str(home / ".cache"),
                XDG_DATA_HOME=str(home / ".local/share"), XDG_STATE_HOME=str(home / ".local/state"),
                FLATPAK_USER_DIR=c["store"],
                DBUS_SESSION_BUS_ADDRESS="unix:path=/nonexistent/session_bus",
                DBUS_SYSTEM_BUS_ADDRESS="unix:path=/nonexistent/system_bus")


def spawn(args):
    directory = runtime_directory(os.environ.get("CF_LW_PORTAL_DIR", ""))
    c = json.loads((directory / "context.json").read_text())
    need(netns() == c["netns"] and netns() != os.environ.get("CASTOM_HOST_NETNS"),
         "decoder guard outside managed namespace")
    decoded = parse_spawn(args, c)
    if decoded is None:
        # The marker is outside the Flatpak filesystem. The launcher checks
        # both this marker and the denied command's exit status.
        with (directory / "guard-proof").open("x"):
            pass
        return DENIED
    validate_socket(decoded[2])
    for name in os.listdir("/proc/self/fd"):
        fd = int(name)
        if fd > 2 and fd != decoded[2]:
            try:
                os.close(fd)
            except OSError:
                pass
    os.set_inheritable(decoded[2], True)
    (directory / ("decoder-" + Path(decoded[1]).name)).touch(exist_ok=True)
    print("PASS: guarded offline Glycin decoder " + Path(decoded[1]).name, flush=True)
    os.execve(FLATPAK, decoder_command(c, decoded), clean_env(directory, c))


# Executed inside a minimal Flatpak before the real browser gets the local bus.
PROBE = r'''
set -eu
id=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.GetId)
[ "$id" = "$PROBE_BUS_ID" ]
[ ! -S /run/dbus/system_bus_socket ]
# The bus must reject the method, rather than merely fail in the portal.
if denial=$(gdbus call --session --dest org.freedesktop.portal.Flatpak --object-path /org/freedesktop/portal/Flatpak --method org.freedesktop.portal.Flatpak.CreateUpdateMonitor '{}' 2>&1); then
    echo "ERROR: update monitor allowed"; exit 1
fi
case "$denial" in
    *org.freedesktop.DBus.Error.AccessDenied*) ;;
    *) echo "ERROR: update monitor denial not verified: $denial"; exit 1 ;;
esac
rc=0
flatpak-spawn --sandbox --no-network --watch-bus --directory=/ /bin/sh -c "exit 61" || rc=$?
[ "$rc" = 126 ]
'''


def wait_ready(predicate, process, message):
    until = time.monotonic() + 5
    while time.monotonic() < until:
        need(process.poll() is None, message)
        try:
            if predicate():
                return
        except subprocess.SubprocessError:
            pass
        time.sleep(0.05)
    raise ValueError(message)


def terminate(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def launch(args):
    directory = runtime_directory(os.environ.get("RUNTIME_DIRECTORY", ""))
    c = context()
    portal = next((p for p in PORTALS if os.access(p, os.X_OK)), None)
    need(portal and os.access("/usr/bin/dbus-daemon", os.X_OK),
         "LibreWolf requires the distribution Flatpak Portal and dbus-daemon")
    need(not any(directory.iterdir()), "unexpected files in LibreWolf runtime directory")
    (directory / "loader-home").mkdir(mode=0o700)
    (directory / "context.json").write_text(json.dumps(c))
    (directory / "bus.conf").write_text(bus_config(directory / "bus"))
    env = dict(os.environ)
    env.pop("FLATPAK_PORTAL_MOCK_FLATPAK", None)
    env.pop("GLYCIN_DISABLE_SANDBOX", None)
    env.update(CF_LW_PORTAL_DIR=str(directory), FLATPAK_USER_DIR=c["store"],
               DBUS_SESSION_BUS_ADDRESS="unix:path=" + str(directory / "bus"),
               DBUS_SYSTEM_BUS_ADDRESS="unix:path=/nonexistent/system_bus")
    portal_env = clean_env(directory, c)
    portal_env.update(DBUS_SESSION_BUS_ADDRESS=env["DBUS_SESSION_BUS_ADDRESS"],
                      CF_LW_PORTAL_DIR=str(directory), FLATPAK=str(Path(__file__).resolve()))
    daemon = worker = browser = None
    try:
        daemon = subprocess.Popen(["/usr/bin/dbus-daemon", "--nofork",
                                   "--config-file=" + str(directory / "bus.conf")],
                                  env=portal_env, stdin=subprocess.DEVNULL)
        wait_ready(lambda: (directory / "bus").is_socket(), daemon, "local bus not ready")
        names = bus("ListActivatableNames", env=env)
        need(set(re.findall(r"'([^']+)'", names)) <= {DBUS}, "unexpected bus activation")
        worker = subprocess.Popen([portal, "--no-idle-exit"], env=portal_env,
                                  stdin=subprocess.DEVNULL)
        wait_ready(lambda: bus("NameHasOwner", PORTAL, env=env) == "(true,)",
                   worker, "local Flatpak Portal not ready")
        need(os.readlink(f"/proc/{worker.pid}/ns/net") == c["netns"], "portal namespace mismatch")
        bus_id = bus("GetId", env=env)
        subprocess.run([FLATPAK, "run", "--user", "--sandbox", "--unshare=network",
                        "--session-bus", "--talk-name=" + PORTAL, "--no-a11y-bus",
                        "--nosocket=session-bus", "--nosocket=system-bus",
                        "--nofilesystem=host:reset", "--env=PROBE_BUS_ID=" + bus_id,
                        "--command=sh", APP, "-c", PROBE], env=env,
                       check=True, timeout=15, stdin=subprocess.DEVNULL)
        need((directory / "guard-proof").is_file(), "portal ignored the restricted spawn guard")
        print("PASS: private LibreWolf portal and denied arbitrary spawn verified", flush=True)
        boundary = args.index("--")
        args = args[:boundary] + ["--env=PROBE_BUS_ID=" + bus_id] + args[boundary:]
        browser = subprocess.Popen(args, env=env)
        while browser.poll() is None:
            need(daemon.poll() is None and worker.poll() is None, "LibreWolf portal lost")
            time.sleep(0.2)
        return browser.returncode if browser.returncode >= 0 else 128 - browser.returncode
    finally:
        terminate(browser)
        terminate(worker)
        terminate(daemon)


def interrupted(_signum, _frame):
    raise SystemExit(143)


def main():
    os.umask(0o077)
    need(os.getuid() != 0, "LibreWolf portal must not run as root")
    if sys.argv[1:2] == ["run"]:
        try:
            return spawn(sys.argv[1:])
        except (ValueError, KeyError, OSError):
            print("DENIED: unsupported Flatpak Portal spawn", file=sys.stderr, flush=True)
            return DENIED
    need(sys.argv[1:3] == ["launch", "--"], "invalid portal launcher request")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    return launch(sys.argv[3:])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        print("ERROR: LibreWolf local portal: " + str(error), file=sys.stderr)
        sys.exit(1)
