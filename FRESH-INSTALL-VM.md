# Fresh installation acceptance: isolated Ubuntu/GNOME VM

This is an **operator protocol**, not evidence that a clean installation has
already succeeded. Use the exact reviewed candidate archive and retain its
SHA-256 and receipt. The source CI `--plan` smoke check exercises only archive
contents and read-only planning on a headless runner; it cannot substitute for
real GNOME, Flatpak, systemd, Polkit or kernel BPF testing.

## Safety boundary

Use a **separate full virtual machine** running Ubuntu with GNOME on Wayland,
x86_64 and systemd 257 or newer. Prefer Ubuntu 26.04 to match the first
maintainer-tested environment. The VM must have its **own guest kernel,
systemd PID 1, /run, /sys/fs/bpf, GNOME session, D-Bus and user home**. Do not
substitute Distrobox, chroot, a shared-kernel container, or a second directory
on the production laptop. The privileged installer manages a singleton host
controller and cannot isolate one live deployment merely by changing --project.

Create a guest snapshot before installation. Use a disposable user and
disposable proxy credentials. Never copy production `data/`, Secret Service
passwords, or browser profiles into the guest. Keep the primary host's existing
`castom-firefoxd`, `rc4` directory and profile stores untouched.

## Guest prereqs and evidence

Log in to the guest's normal **GNOME Wayland** session and run as a normal user.
Record the following output (it contains no proxy secrets):

```bash
printf 'OS: '; . /etc/os-release; printf '%s\n' "$PRETTY_NAME"
uname -r
systemctl --version | head -n 1
printf 'Session: %s Desktop: %s\n' "${XDG_SESSION_TYPE:-unset}" "${XDG_CURRENT_DESKTOP:-unset}"
printf 'Architecture: '; uname -m
printf 'User ID: '; id -u
findmnt -n -o FSTYPE --mountpoint /sys/fs/cgroup
findmnt -n -o FSTYPE --mountpoint /sys/fs/bpf
systemctl show castom-firefoxd.service -p LoadState -p ActiveState --no-pager
```

**Stop** if the controller is anything other than `LoadState=not-found`, or
if the VM lacks the documented systemd, Wayland, cgroup v2 or bpffs
capabilities. Do not delete controller files or disable protections to force
installation. The check is performed in the **guest**, not on the host.

## Use the exact candidate archive

Obtain the `verified-installation-artifact` from the reviewed GitHub
Actions run and copy its extracted files (archive, `SHA256SUMS`, and receipt)
to a private guest directory; do not download an unreviewed archive by a
moving branch name. For example, after copying them under
`$HOME/Downloads/cf-artifact`:

```bash
(
    set -euo pipefail
    umask 077
    ART="$HOME/Downloads/cf-artifact"
    cd "$ART"
    sha256sum --check SHA256SUMS
    mapfile -t archives < <(find "$ART" -maxdepth 1 -type f -name 'castom-firefox-*.tar.gz' -print)
    (( ${#archives[@]} == 1 ))
    mkdir -m 700 "$HOME/cf-fresh-acceptance"
    tar -xzf "${archives[0]}" --no-same-owner --no-same-permissions -C "$HOME/cf-fresh-acceptance"
    mapfile -t roots < <(find "$HOME/cf-fresh-acceptance" -mindepth 1 -maxdepth 1 -type d -name 'castom-firefox-*' -print)
    (( ${#roots[@]} == 1 ))
    printf 'Verified source: %s\n' "${roots[0]}"
    printf 'Archive SHA-256: '
    sha256sum "${archives[0]}"
)
```

Verify the printed digest matches the reviewed release receipt. The only
approved installer source is the just-extracted archive. Do not use the
working `rc4` directory or the developer Git checkout as an installer.

## Read-only plan before installation

In the **guest**, set `SRC` to the verified extracted archive root printed
above, and use an empty target such as
`$HOME/cf-fresh-acceptance/instance` in a private parent directory:

```bash
SRC="$HOME/cf-fresh-acceptance/castom-firefox-6.0-rc4"
PROJECT="$HOME/cf-fresh-acceptance/instance"
test -d "$SRC" && test ! -e "$PROJECT" || exit 1
bash "$SRC/install.sh" --plan --project "$PROJECT"
```

Review OS, session, controller absence, package list, target path and any
`UNMET` result. Do not treat a successful `--plan` exit as preflight
success: the plan intentionally reports unmet capabilities without
activating or changing the guest. Confirm it did not create `$PROJECT`.

## Full guest install and behavior

Only after a clean plan and an available VM snapshot, run **inside the guest**:

```bash
bash "$SRC/install.sh" --install --project "$PROJECT"
bash "$SRC/install.sh" --check --project "$PROJECT"
"$PROJECT/castom-firefox" version
"$PROJECT/castom-firefox" ping
```

The installer may request `INSTALL` confirmation, sudo authentication,
install missing packages and fetch pinned sing-box/Firefox components.
Those operations change the guest only. If preparation fails, retain logs
and use the documented resume/recovery path rather than deleting the
controller or transaction journals. Do not record credentials in logs.

With GNOME and an unlocked Secret Service, open the installed Manager from
the guest app launcher. Verify an **empty initial proxy catalogue**, create a
disposable proxy entry and a new `fresh-smoke` profile, then launch Firefox.
Check profile state, BPF, IP/DNS route, ordinary Firefox/Flatpak separation,
and bookmark persistence after stop/relaunch. For authenticated proxies
check wrong-password fail-closed behavior with test credentials only.
Close Firefox and verify `idle fresh-smoke` and no leftover guest profile
processes. Test desktop-entry launch separately from Manager launch.

Record the guest OS, kernel, systemd and Flatpak versions, source commit,
archive SHA-256, operator, date, outputs and manual observations. Mark
`fresh-install` as passed **only** after actual install + desktop smoke
on the exact archive. Headless CI and tests with mocked root services
are supporting evidence, not desktop acceptance.

## Cleanup

Revert or delete the **VM snapshot/VM** when finished. Do not run
`uninstall.sh`, `systemctl stop`, or privileged cleanup on the
physical host as part of this guest test.
