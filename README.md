# Castom Firefox

A Linux GTK4 manager for isolated Firefox profiles with independent proxies, DNS,
network namespaces, eBPF fail-closed protection and encrypted backups.

**Status: 6.0 RC4 installer candidate — unchanged 6.0 RC3 application payload.**

**Release blocked:** the project-local `data/` layout and privileged runtime integration are not complete. Do not treat this development branch as a final release.
Ubuntu/GNOME is the primary target; clean installation and Arch Linux/Hyprland
compatibility remain unverified. This is not an independently audited security
product or an anonymity guarantee.

[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) ·
[Changelog](CHANGELOG.md) · [GPL-3.0 license](LICENSE) ·
[License scope](LICENSE-STATUS.md) ·
[Release checklist](RELEASE-CHECKLIST.md)

## Features

- Manage multiple Firefox profiles from a GTK4 interface or the command line.
- Use a dedicated Firefox Flatpak installation and runtime, without falling back
  to or modifying the ordinary Firefox installation.
- Assign independent SOCKS5, HTTP or HTTPS upstream proxies and DNS-over-HTTPS
  settings to profiles, including authenticated proxies through Secret Service.
- Isolate managed browsers in loopback-only Linux network namespaces, with a
  dedicated gateway and enforced cgroup BPF endpoint restrictions.
- Configure profile-specific locale, language, time zone and browser storage.
- Clone, archive, restore and transfer profiles; create encrypted backups.
- Inspect and update managed Firefox, its runtime and sing-box with explicit
  checks and guarded maintenance operations.

## System architecture

The desktop application runs as the normal user. A local privileged controller
manages networking and launches per-profile systemd services. The controller
accepts validated JSON requests through a Unix domain socket, verifies the
configured client UID with `SO_PEERCRED`, and the client verifies that the peer
is root. The root controller does not import user-owned application code as root.

```mermaid
flowchart TD
    UI[GTK4 manager / CLI] --> Core[Profile, proxy and DNS management]
    Core --> RPC[Unix socket RPC]
    RPC --> Broker[Root controller: castom-firefoxd]
    Broker --> NS[Per-profile network namespace]
    Broker --> GW[DynamicUser sing-box gateway]
    Broker --> BPF[cgroup v2 / eBPF policies]
    NS --> FF[Private Flatpak Firefox]
    Core --> Secret[Secret Service / Libsecret]
    UI --> Data[Backup, transfer and updates]
```

The application version and controller API version are intentionally different:
RC3 retains the existing controller API 5.5 and update protocol 5.7. The source
payload's VERSION remains `6.0-rc2` for manifest provenance; the installer selects
`6.0-rc3` when staging or upgrading a project. No controller replacement is
required for a recognized RC2 upgrade.

### Network architecture

```mermaid
flowchart LR
    FF[Firefox] --> SOCKS[127.0.0.1:1080]
    SOCKS --> NR[NetNS socat relay]
    NR --> US[Unix domain socket]
    US --> HR[Host socat relay]
    HR --> SB[sing-box gateway]
    SB --> UP[Selected IPv4 upstream proxy]
    UP --> WEB[Remote destinations]
    UP --> DNS[Selected DoH resolver]
```

The browser inherits the expected network namespace and checks that it is not
in the host namespace. Its only network interface is loopback. The Flatpak
launcher explicitly shares that namespace, restricts filesystem access to the
profile, disables X11 and session/system bus sockets, and permits Wayland.
The profile uses a local SOCKS5 listener; the two relays cross the namespace
boundary through a Unix socket rather than a routed veth interface.

The sing-box gateway has a distinct dynamic systemd user, service restrictions
and a per-profile credential configuration. The selected upstream IPv4 address
and port are pinned in an eBPF map, which is frozen after configuration.
The controller verifies four socket-address hooks (`cf_connect4`, `cf_connect6`,
`cf_sendmsg4`, `cf_sendmsg6`) and the two systemd ingress/egress IP filters.
Gateway IPv6 connections and UDP sends are denied; the gateway's outbound TCP
connections are restricted by the endpoint policy and systemd IP filters.
The controller also checks the gateway process and periodically re-verifies the
policy (nominal four-second cooperative interval). Verification failures trigger
network shutdown; this is not an independent hard real-time watchdog.

### DNS and proxy semantics

- Browser destination resolution uses the configured DoH resolver via the
  selected upstream proxy, with TLS certificate verification. Presets include
  Cloudflare, Quad9, Google and AdGuard; custom public IPv4 DoH endpoints are
  supported.
- The upstream proxy itself must have an IPv4 endpoint. If its address is a
  hostname, the unprivileged client performs a **direct bootstrap DoH request**
  to Cloudflare at `1.1.1.1` before the profile gateway starts. There is no system
  DNS fallback. Use a numeric IPv4 proxy address to avoid this bootstrap request.
- Dual mode refers to destination address handling through the proxy, not an
  IPv6-capable host gateway. IPv4-only mode rejects IPv6 destinations.
- Plain SOCKS5/HTTP authentication is not encrypted by the proxy protocol itself.
  The HTTPS proxy option enables TLS with hostname verification.
- The browser traffic isolation policy is not a system-wide VPN or firewall.
  Management traffic, such as update checks and bootstrap resolution, is outside
  the managed browser namespace.

### Storage, updates and security boundaries

The independent user Flatpak installation is located at
`~/.local/share/castom-firefox/flatpak/`. The private launcher verifies the
installation directory, ownership, permissions and actual Firefox/runtime
locations; it refuses overlaps with ordinary Flatpak and does not fall back.
The managed Firefox ref is `app/org.mozilla.firefox/x86_64/stable`.

Profile homes and configurations reside in `profiles-v4/`, archived profiles in
`archives-v4/`, and proxy metadata in `proxy-catalog/` within the live project.
Proxy credentials are stored through Libsecret, not in the catalogue. Encrypted
`.cfbackup` archives use TAR, Zstandard and GnuPG symmetric AES-256 with iterated
and salted S2K (SHA-512); archive verification checks the manifest and contents.
Secret Service passwords are excluded and must be configured again on another
system. Profile import requires a local proxy assignment. Keep all live data,
including encrypted backups, outside the source checkout.

The update subsystem checks official sing-box release metadata, validates the
archive size and SHA-256, extracts the expected Linux amd64 executable only,
and inspects candidate binaries in an offline Bubblewrap sandbox. The dedicated
root helper handles privileged changes; the browser and downloaded sing-box
binary are not executed as root. Firefox updates require a verified backup;
runtime updates and supported Firefox rollback use the independent Flatpak
store. Rollback depends on availability of the recorded commit.

See [SECURITY.md](SECURITY.md) for threat-model limitations, including trusted
root/kernel/compositor, other processes running under the desktop UID, alternate
filesystem mounts, upstream proxies and browser fingerprinting.

## Source repository layout

```text
.
├── install.sh / installer.py       # Entrypoint and preserved RC3 stages
├── universal.py                    # RC4 environment detection and orchestration
├── uninstall.sh                    # Reversible deactivation
├── system-setup.py                 # Explicit privileged bootstrap
├── check.py / helpers.py / migrate.py
├── manifest.json                   # SHA-256 source manifest
├── payload/
│   ├── VERSION / castom-firefox    # Version fixture and CLI entry point
│   ├── app/
│   │   ├── core/                   # Profiles, proxies, DNS, launch and RPC
│   │   ├── ui/                     # GTK4, desktop entries and localization
│   │   ├── updates/                # Private Flatpak and sing-box maintenance
│   │   ├── storage/                # Encrypted backups and recovery
│   │   └── transfer/               # Encrypted profile export/import
│   ├── system/controller/          # Root broker, admin helper and BPF source
│   ├── v5.5/                       # Compatibility launch bridge
│   └── v5.6/                       # Compatibility desktop bridges
├── fixtures/ / original/           # Historical source-only migration fixtures
├── tests/                          # Application/controller regression tests
├── test_installer.py               # Staged installer unit tests
├── test_universal.py               # RC4 orchestration and artifact tests
├── test_current.py / test_migration.py
└── .github/workflows/tests.yml      # Source regression CI
```

The repository contains the installer package. RC4 can deploy verified local
copies into the checkout root; tracked source files remain separate.
Always use `--project /physical/path/to/project` when operating from a separate
checkout. Historic versioned paths preserve compatibility; they are not user data.

## Dependencies and platform requirements

| Requirement | Purpose |
| --- | --- |
| Linux x86_64 (amd64), cgroup v2, mounted bpffs | Network namespaces and cgroup eBPF |
| systemd >= 257 | Controller and transient services, including PrivatePIDs |
| Python >= 3.11, Bash | Application, installer and launch scripts |
| GTK4, PyGObject, Libsecret | User interface and credential API |
| Wayland, user D-Bus session | Desktop integration; X11 is not supported |
| Secret Service provider | Required for authenticated proxies; can be activated later |
| Flatpak, Bubblewrap | Independent Firefox deployment and offline binary checks |
| sing-box (Linux amd64, compatible with the supplied templates) | SOCKS gateway, DoH and upstream connections |
| iproute2, socat | Network namespace configuration and relay services |
| Clang, bpftool, Linux/libc headers | Compile, load and verify BPF programs |
| curl with HTTP/2, CA certificates | Connectivity checks and TLS |
| GnuPG, Zstandard | Encrypted backups and transfers |
| util-linux | `findmnt`, `setpriv`, `prlimit` and related tools |
| xdg-utils, desktop-file-utils, GLib tools | Desktop and D-Bus integration |
| Host and Flatpak locales | Profile-specific language and locale configuration |

A directory/file manager handler is recommended for opening profile folders.
A compatible Secret Service implementation (for example GNOME Keyring) may
need to be installed separately on a minimal Wayland session. The installer
reports its availability but does not configure a keyring or compositor.
No fixed minimum Flatpak, kernel or sing-box version is claimed beyond the
capabilities checked by the installer and the supplied sandbox/configuration.

The following package names are the installer's current distribution plans;
they are not a guarantee of package availability on every release:

| Ubuntu | Arch Linux |
| --- | --- |
| `python3`, `python3-gi`, `gir1.2-gtk-4.0`, `gir1.2-secret-1` | `python`, `python-gobject`, `gtk4`, `libsecret` |
| `flatpak`, `ostree`, `rsync`, `bubblewrap`, `socat`, `iproute2`, `curl` | `flatpak`, `ostree`, `rsync`, `bubblewrap`, `socat`, `iproute2`, `curl` |
| `xdg-utils`, `desktop-file-utils`, `libglib2.0-bin`, `locales` | `xdg-utils`, `desktop-file-utils`, `glib2`, `glibc` |
| `ca-certificates`, `util-linux`, `linux-libc-dev`, `libc6-dev` | `ca-certificates`, `util-linux`, `linux-api-headers` |
| `clang`, `bpftool`, `gpg`, `zstd` | `clang`, `llvm`, `bpf`, `gnupg`, `zstd` |

RC4 fetches a pinned official sing-box release for new installations; the binary
is not bundled or installed as a distro service. The explicit RC3 staged path
still accepts a separately obtained trusted executable. Use `--plan` to see the
actual missing packages and capability checks without writing anything. Package
installation needs explicit consent; Arch uses `pacman -Syu --needed` to avoid
partial upgrades.

| Platform | Status |
| --- | --- |
| Ubuntu / GNOME / Wayland | Primary target; RC3 migration verified on an existing Ubuntu 26.04.1 / GNOME installation; clean installation remains unverified |
| Arch Linux / Hyprland / Wayland | Candidate dependency and desktop checks; integration not verified |
| Other distributions, X11, ARM | Not supported by this installer |

## RC4 universal installer (candidate)

Run from the chosen source checkout as the normal desktop user inside a
Wayland session. Python 3 (at least 3.11), Bash and
sudo are required to start; the installer will print the bootstrap commands if
Python is absent. The application version remains **6.0-rc3** because this
candidate changes the installer, not the application payload.

Git does not preserve directory permissions, so clone or extract the source
package with a restrictive umask (including on systems using umask 0002):

```bash
(umask 077; git clone --branch develop/rc4-installer https://github.com/ezyhook/castom-firefox.git)
cd castom-firefox
./install.sh --installer-version
./install.sh --plan
./install.sh
```

The installer rejects directories and files writable by the group or other
users. If an existing checkout is rejected, use a new checkout with the umask
above, or review its ownership and permissions before removing group/other write
bits. Do not chmod the live application, follow symlinks, or use sudo to run the
installer. `--plan` never changes checkout permissions.

The default target is the physical directory containing `install.sh`, regardless
of the current working directory, its name or the user's home directory. A fresh
checkout is staged in place; no additional application directory is created.
The tracked `payload/` remains the verified source; deployed copies at the
checkout root are ignored by Git. An interrupted initial staging can be resumed
only after checking the exact published source files and empty data directories.
A source checkout directly inside a verified existing RC2/RC3 project defaults
to that parent instead, for compatibility with existing deployments. A controller
belonging to a different project is never replaced. Optional `--project` paths
are resolved physically (relative to the invoking shell's working directory).
For example, to inspect an existing project:

```bash
./install.sh --plan --project /absolute/path/to/existing/project
```

The plan is read-only and reports detected distribution, architecture, desktop,
Wayland socket, user bus, missing packages and optional desktop capabilities.
Unsupported environments and unmet hard requirements stop before installation.
`--plan` reports missing package/capability checks; `--check` remains the explicit
staged verification command with a failing status when required checks fail.

`./install.sh --data-plan` inventories legacy data and the proposed `data/`
layout without creating, changing or moving any files. It reports conflicts,
unsafe paths and separate filesystems. It does not enable migration or certify
readiness. See [the data layout audit](DATA-LAYOUT.md) for the remaining work.
The [trusted runtime handoff](ROOT-RUNTIME.md) implements project-local persistent
controller artifacts with independently pinned root execution copies under `/run`.
CF-014 adds the actual layout-2 controller and explicit fresh root setup. OneShot
still selects the legacy deployment pending migration and live acceptance;
CF-015 adds protected content-addressed sing-box stage/trial/activation/rollback
for layout 2, with systemd-owned persistent authorization;
do not manually activate the new root action on an existing installation.
It is not enabled by `./install.sh`. Maintainer release review:
`python3 -B release_path_review.py --details` (currently nonzero by design).

The default action checks actual installed state, asks for consent, installs
missing distro packages, checks GTK4/Libsecret and host capabilities, compiles a
BPF probe without privilege, obtains sing-box, stages the application without replacing existing paths,
installs the private Firefox Flatpak, checks sing-box in the offline sandbox,
invokes the existing privileged controller helper after explicit approval, syncs
XDG launchers and verifies the controller's actual project and user. The same
`--install` action can be rerun after an interrupted Flatpak or desktop step;
state is revalidated from actual files and controller state, not a trusted flag
in a progress log. An unknown or partial privileged deployment requires manual
review. On an existing migrated RC3 project, the default action verifies the
controller and resynchronizes the manager and all profile launchers without
changing the installed version or code. Close the manager and isolated browsers
before running it. Launchers are written to the current user's XDG applications
directory and checked against the live project's physical path, including every
profile action and the installed PNG icons. No dock favorites or compositor
settings are modified. Use explicit `--upgrade` for the existing RC2-to-RC3
migration.

On Arch, any required package installation is a full `pacman -Syu --needed`
transaction. The orchestrator exits with status 75 after the transaction; reboot
if required, then rerun the same command with the original arguments. This avoids
continuing with libraries or a kernel that may have just been replaced.
System package transactions are not rolled back by Castom Firefox.

### sing-box provenance

The default source is the upstream immutable [sing-box v1.14.8 release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.8),
asset `sing-box-1.14.8-linux-amd64.tar.gz` (32,060,183 bytes). The installer pins
the upstream GitHub release asset SHA-256:

```
6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7
```

The digest was obtained from upstream release metadata before publishing this
candidate. The installer downloads over HTTPS, verifies the exact size and hash,
extracts only the named regular Linux amd64 executable into a private temporary
directory, and validates its ELF header. It then uses the existing offline
Bubblewrap checks and the privileged helper's independent binary SHA-256 check.
It does not fetch a mutable checksum at installation time, execute the downloaded
binary as root, add vendor package repositories, or enable the distro sing-box
service. The pinned digest is a supply-chain integrity check, not an independent
publisher-signature or build-attestation verification. Updating it requires review.

A manually approved alternative remains available:

```bash
./install.sh --install --project /absolute/path/to/new/project \
  --binary /absolute/path/to/trusted/sing-box --sha256 VERIFIED_SHA256
```

GNOME and Hyprland are detected independently of the distribution. A running or
D-Bus-activatable Secret Service provider is reported without being activated;
a compatible keyring must be configured for authenticated proxies. The directory
handler and host locales are reported, and profile-specific Flatpak locales are
still checked at launch. No compositor, PAM, keyring, locale, kernel, AppArmor or
bpffs mount settings are automatically changed. No ordinary Firefox installation
is required or modified. Real Ubuntu and Arch desktop integration tests remain
outstanding; the RC4 tests are local unit tests with mocked privileged operations.

### Data layout status

The checkout-relative installer is the first step towards a project-local
`data/` layout. This candidate deliberately preserves the RC3 storage ABI: profile
and archive directories, catalogues, update state, and the independent Flatpak
store are not relocated yet. `/data/` is reserved and excluded from Git.
Existing installations are not migrated or rewritten by this change. A separate
reviewed data-path migration is required before claiming that all persistent
application data is contained in `data/`. System integration and protected
privileged code remain outside user-writable storage.

## Existing RC2 project

Close the manager and all managed Firefox instances. Ordinary Firefox/Chrome and
proxypanel are not touched. Run as the desktop user:

```
bash v6.0-rc3/install.sh --check
bash v6.0-rc3/install.sh --test
bash v6.0-rc3/install.sh --upgrade
./castom-firefox version
./castom-firefox ping
```

For a separate Git checkout, set `PKG` to the checkout path and run the same
installer commands as `bash "$PKG/install.sh" --check --project "$PROJECT"` (and
likewise for `--upgrade` and `--rollback`). Run `--test` from the checkout.

Only the live VERSION changes (with a backup). The installer verifies known program files,
controller source hashes, the root peer and independent Firefox/runtime. Unknown
changes cause refusal, not replacement. Rollback: `bash v6.0-rc3/install.sh --rollback`.
The existing RC2 installer will see a different VERSION until rollback. The legacy `v5.6/desktop_action.py` bridge is invoked through Python; its owner execute bit is optional. All other required executable bits and source hashes are still checked.

## Manual staged installation (RC3 fallback; test on a spare Ubuntu GNOME installation first)

Extract the package outside the target directory. Use a new physical absolute
path with an existing user-owned, non-group-writable parent, without spaces.
Do not use a system that already has a Castom Firefox controller installed.

```
PKG=/absolute/path/v6.0-rc3
PROJECT="$HOME/castom_firefox"
bash "$PKG/install.sh" --check --project "$PROJECT"
bash "$PKG/install.sh" --dependencies
# Only if needed: explicit consent, distro package manager will ask again.
# Arch uses a full system upgrade (no partial upgrades).
bash "$PKG/install.sh" --install-deps
bash "$PKG/install.sh" --fresh --project "$PROJECT"
bash "$PKG/install.sh" --flatpak --project "$PROJECT"
```

`--fresh` only stages code and empty private data directories, atomically, never
merges or replaces a directory. `--flatpak` uses only the independent user store;
it adds official Flathub if necessary and asks for installation consent. It never
requires ordinary Firefox to be installed. Downloads and package installation are
explicit separate actions. Failed Flatpak installs may leave the private store
for a subsequent retry. No global Flatpak configuration is changed.

Choose a trusted Linux amd64 sing-box binary (official release with independently
verified checksum or a distro package). A bare SHA256 confirms consistency, not
publisher authenticity. The manual staged path does not fetch or install sing-box, add
vendor APT repos, or start the distro sing-box service. The supported sandbox
library allowlist is the same as RC2; a differently linked binary may fail.

```
bash "$PKG/install.sh" --prepare-sing-box --project "$PROJECT" --binary /usr/bin/sing-box
```

This inspects the version and sample configuration in the existing offline sandbox and prints the exact
explicit sudo command including the SHA256. Read that command before executing.
The root helper only accepts the fresh project marker and refuses any existing
Castom Firefox system paths. It verifies all six root sources, copies the approved
binary to the dedicated location, compiles BPF, installs and enables the controller,
and checks the API as the desktop user. It never executes the binary as root.
Real systemd/BPF setup is not tested in the build environment. A failed install
may retain files if service shutdown cannot be verified; inspect the error.

```
bash "$PKG/install.sh" --desktop --project "$PROJECT"
bash "$PKG/install.sh" --check --project "$PROJECT"
"$PROJECT/castom-firefox" ping
"$PROJECT/castom-firefox"
```

Create proxies and profiles in the manager. No sample proxy is silently installed.
Secret Service and file manager availability are reported, not automatically
changed. Install/activate a compatible keyring if needed; generate needed host
and independent Flatpak locales before launching profiles. No AppArmor or kernel
configuration is changed. Wayland, cgroup2, mounted bpffs, systemd >= 257, x86_64,
GTK4/Libsecret and an offline Bubblewrap-compatible sing-box are required.

## Reversible deactivation (not full deletion)

Close the manager and all managed browsers. You can run `bash "$PKG/uninstall.sh" --project "$PROJECT"` (confirmation and sudo required), or use these explicit separate actions:

```
sudo /usr/bin/python3 -I "$PKG/system-setup.py" disable "$PROJECT"
bash "$PKG/install.sh" --remove-launchers --project "$PROJECT"
```

The controller is disabled and owned shortcuts removed. User data, code, Flatpak,
Keyring, dedicated sing-box and service files are retained. The root helper checks
the actual configured UID/project and exact controller sources. To reactivate, run `bash "$PKG/install.sh" --reactivate --project "$PROJECT"`, or:

```
sudo /usr/bin/python3 -I "$PKG/system-setup.py" enable "$PROJECT"
bash "$PKG/install.sh" --desktop --project "$PROJECT"
```

Full package/file removal is deliberately deferred until clean installation and
recovery are tested on Ubuntu; no recursive removal of data or legacy versions.
Do not run the clean installation path on your currently working laptop.

## Command-line interface

From the live project, as the normal desktop user:

```bash
./castom-firefox version
./castom-firefox ping
./castom-firefox
./castom-firefox start PROFILE
./castom-firefox status PROFILE
./castom-firefox journal PROFILE
./castom-firefox idle PROFILE
./castom-firefox stop PROFILE
./castom-firefox updates status
./castom-firefox updates check
./castom-firefox updates runtimes
```

Replace `PROFILE` with an existing managed profile. The start command remains
attached until the managed session ends. Create profiles and configure proxies
through the manager. For backup and transfer commands, use the actual relocated
modules or their GUI equivalents:

```bash
/usr/bin/python3 app/storage/backup.py create /absolute/path/snapshot.cfbackup
/usr/bin/python3 app/storage/backup.py verify /absolute/path/snapshot.cfbackup
/usr/bin/python3 app/storage/backup.py backup-update /absolute/path/before-update.cfbackup
/usr/bin/python3 app/transfer/transfer.py export PROFILE /absolute/path/profile.cfbackup
```

Passwords are entered interactively, not as command-line arguments. Close
managed browsers before backups, restores and maintenance that require idle
profiles. Use the GUI or the module's `--help` for restore and import options.
Do not use the legacy `v5.8/backup.py` path printed by the direct Firefox update
refusal in RC3; the current path is `app/storage/backup.py`.

## Troubleshooting

- Run the installer `--check --project "$PROJECT"` before any changes.
- Use `./castom-firefox ping`, `status PROFILE` and `journal PROFILE` to inspect
  the controller and profile services. For controller logs, use
  `journalctl -u castom-firefoxd.service -b` (permissions may require sudo).
- If a package integrity, private Flatpak, BPF or gateway check fails, resolve
  the reported problem rather than bypassing the check or switching to the
  ordinary browser.
- If authentication fails, check the desktop Secret Service and proxy entry.
  If bootstrap DNS fails, verify connectivity or use a numeric IPv4 endpoint.
- Redact credentials, profile data, private endpoints and logs before reporting
  an issue. Do not disable AppArmor or kernel security settings.

## Tests

`--test` runs the existing installer tests in temporary directories, using mocks for privileged
operations and external programs. `--test-universal` runs the RC4 orchestration
and release-extraction tests. `--regression` runs RC2 application/controller
regressions with isolated test HOME. Three historical installer tests are excluded.
The test fixture payload VERSION remains RC2 for exact provenance; staging or
migration selects RC3. System source names and compatibility paths are unchanged.

## License

Original Castom Firefox userspace, installer, controller, tests, documentation
and artwork are licensed under the GNU General Public License version 3 only
(`GPL-3.0-only`). See [LICENSE](LICENSE).

The original BPF source is separately licensed under the GNU General Public
License version 2 or later (`GPL-2.0-or-later`). See
[the GPL version 2 text](LICENSES/GPL-2.0-or-later.txt) and
[license scope](LICENSE-STATUS.md) for the exact source paths.

Third-party material and external dependencies retain their own licenses and
notices. Castom Firefox is an independent project and is not affiliated with
Mozilla. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).


### CF-012 development storage status

The layout-2 userspace paths and migration preparation are now implemented and
covered by automated tests (`test_storage_v2.py`, `test_data_migration.py`).
The normal installer still selects the legacy storage layout until the trusted
runtime, verified Flatpak/OSTree relocation and the recoverable migration
coordinator are integrated. Do not manually create a layout marker or move
existing profiles. `--data-plan` remains read-only. See [DATA-LAYOUT.md](DATA-LAYOUT.md)
for the remaining release blockers. Existing RC3 sources remain accepted only
as an exact known revision, not as a mixture with the candidate.

For the new data layout, versions belong in metadata, not executable paths.
Desktop launchers generated by the current payload use `app/ui/desktop_action.py`.
The layout-2 candidate uses neutral lock and recovery names under `data/`.
Compatibility bridges remain only for the existing pinned controller and
legacy rollback; layout-2 userspace tests run without them. The installer does
not yet activate layout 2 (see DATA-LAYOUT.md and ROOT-RUNTIME.md).

### CF-016: private Flatpak relocation and explicit compatibility names

`flatpak_migration.py` stages the entire independent store into `data/flatpak/`
without following symlinks, preserves hardlink groups, permissions, ownership,
mtime and extended attributes, verifies SHA-256 contents and runs `ostree fsck`
against the staged repository. All deployed app/runtime refs, commits, origins
and remotes must match. A conflicting target, external parent repository,
source change or failed verification aborts; original data is retained. The
caller must hold all offline locks, and final publication is not enabled.
The installer requires `rsync` and `ostree` on both supported distributions.
The new local fixture in CI uses a tiny synthetic Flatpak runtime and app, not
a real Firefox download or sandbox launch.

Current application modules use semantic path names. Historical path constants
and authenticated backup wire names are explicit in `project_paths.py`; the
root helper keeps a separate legacy guard, and exact old controller sources
remain frozen for compatibility. `gateway_model.py` replaces the old daemon
import in production offline configuration checks. The canonical source audit
rejects accidental reintroduction of the specified old version identifiers.
Final migration and OneShot selection remain blocked.
