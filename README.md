# Castom Firefox

<p align="center">
  <img src="payload/app/ui/icons/io.github.castomfirefox.Manager.png" width="100" alt="Castom Firefox Network Tunnel manager">
  <img src="payload/app/ui/icons/io.github.castomfirefox.Profile.Firefox.png" width="100" alt="Managed Firefox profile">
  <img src="payload/app/ui/icons/io.github.castomfirefox.Profile.LibreWolf.png" width="100" alt="Managed LibreWolf profile">
</p>

A GTK4 manager for isolated Firefox and optional LibreWolf profiles, independent
proxies and DNS, with a private Flatpak installation and a protected network controller.

**Version 6.1.1.** Network Tunnel artwork distinguishes the
Manager and both browser engines without changing profile data or network
isolation. Optional LibreWolf profiles introduced in 6.1 retain their
immutable identity without migration. The published 6.0 references are unchanged.
The installer, application maintenance and protected controller use the same
`data/` layout. RC2 completed the Ubuntu/GNOME desktop smoke qualification.
The 6.1.1 icon and Wayland integration was accepted by the desktop operator
on Ubuntu/GNOME; protected UoT and actual Firefox HTTP/3 were also confirmed.
See the [6.1.1 observations](RELEASE-ACCEPTANCE.md#611-ubuntu-gnome-observations).
The release channel is determined by the published release and its
[desktop acceptance](RELEASE-ACCEPTANCE.md) for the exact archive, not by
the version string or successful source/CI results alone.

**Primary target:** Ubuntu, GNOME, Wayland, x86_64, systemd 257 or newer.
Arch/Hyprland support is experimental. The supported installation routes are a
new clean deployment and an in-place update of recognized cache-based RC4
revisions. Automatic RC2/RC3 migration is outside this release's scope.

[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) ·
[Release checklist](RELEASE-CHECKLIST.md) · [Desktop acceptance](RELEASE-ACCEPTANCE.md) ·
[License](LICENSE) · [License scope](LICENSE-STATUS.md)

[Development roadmap (audio, TUN, UDP)](https://github.com/ezyhook/castom-firefox/blob/develop/tun-network/TUN-ROADMAP.md) ·
[Progress tracker #3](https://github.com/ezyhook/castom-firefox/issues/3)

## Install

Keep the source checkout or extracted installer separate from the deployed
application. Run the entry point as your normal desktop user inside a Wayland
session. The installer uses explicit privileged operations for dependency and
controller setup.

```bash
umask 077
bash install.sh --plan --project "$HOME/castom-firefox/instance"
bash install.sh --install --project "$HOME/castom-firefox/instance"
bash install.sh --check --project "$HOME/castom-firefox/instance"
```

The parent directory must already exist and belong to your user without group
or other write permission. Create it with `mkdir -m 700 "$HOME/castom-firefox"`
if needed. Project paths must be physical absolute paths without spaces or
Unicode; symlink deployment paths are not supported.

`--plan` reports the deployment, detected platform, missing packages and proposed
package-manager commands without installing packages, downloading binaries or
changing the controller. `--install` installs the listed missing dependencies,
prepares a private Firefox/runtime store, checks the pinned sing-box archive and
offline configuration, activates the controller, and publishes desktop entries.
On Arch, a full package upgrade ends the installer with status 75; reboot if
needed and rerun the same command.

Without `--project`, **all public commands select the same path**: an existing
sibling `instance/` or historical `rc4/` deployment, otherwise a new sibling
`instance/`. If both exist, select one explicitly. Changing the installer
checkout's name does not rename an existing application.

Rerunning `--install` on a recognized layout-2 installation verifies the controller's
project/UID binding and private Firefox, then resynchronizes desktop entries.
It accepts existing profiles and preserves deliberate deactivation. It does not
silently update an older application: use `--upgrade` for that operation.

A new installation starts with an empty proxy catalogue. Add your own SOCKS5,
HTTP or HTTPS proxy, then create a profile. Authenticated proxies require an
available, unlocked Secret Service. No personal endpoints are seeded.
Upgrading an existing installation preserves all saved catalogue entries,
including defaults created by older versions. Remove unused entries from the
Proxies page. A proxy assigned to a profile or archive cannot be deleted until
that reference is removed; editing its connection settings preserves its ID.

### Staged installation

For an explicit preparation/activation split:

```bash
bash install.sh --prepare-fresh --project "$HOME/castom-firefox/instance"
# Use the binary digest printed by preparation:
bash install.sh --activate-fresh --project "$HOME/castom-firefox/instance" --sha256 APPROVED_BINARY_SHA256
```

`--fresh` is an alias for preparation. Preparation can resume an empty deployment
after a failed download or private Flatpak installation. An already prepared
single verified binary is reused. Activation independently verifies the payload,
private Firefox and root source pins. It refuses to overwrite an unrelated
controller or desktop entry.

An independently verified local sing-box binary can be supplied with
`--binary /absolute/path/sing-box --sha256 SHA256`; both options are required.
The default archive URL and reviewed checksum are defined in `universal.py`.
The archive is not trusted merely because it was downloaded over HTTPS.

## Optional LibreWolf profiles

Version 6.1 adds an optional second browser inside the same independent private
Flatpak store. Firefox remains mandatory and the default. After preparing a
**current 6.1 deployment**, close its Manager and browser sessions
and install the optional package from the reviewed installer checkout:

```bash
bash install.sh --install-librewolf --project /absolute/path/to/test/project
```

The installer requires a current idle layout-2 deployment, the signed Flathub
remote and a verified Firefox baseline. It installs or verifies the fixed
`app/io.gitlab.librewolf-community/x86_64/stable` ref only in `data/flatpak/`.
It never modifies an ordinary Flatpak installation.

LibreWolf on modern Freedesktop runtimes needs Glycin's nested image-decoder
sandbox for GTK icons. The 6.1 launcher starts an isolated D-Bus daemon
and guarded Flatpak Portal in the profile's network namespace. The distribution
must provide `dbus-daemon` and `flatpak-portal` (normally part of Flatpak).
The launcher verifies the portal refuses arbitrary commands before starting
the browser. Only the reviewed Glycin image-rs and SVG decoder commands
from the verified private deployment are allowed, with no network or desktop
bus. If this contract changes, launch fails closed. Firefox's no-bus launcher
is unchanged. Desktop qualification of this production path is pending.

Create a new profile and select Firefox or LibreWolf in Manager. The type is
immutable; older configurations without a browser field still mean Firefox.
Firefox retains `home/firefox/` and LibreWolf uses `home/librewolf/` under its
own profile HOME. No profiles are migrated, rewritten or converted.

The user-side client negotiates browser contract 1 with the trusted controller.
The controller selects only a fixed browser identity and checks the owner,
namespace, session generation, Flatpak application identity and real executable
inode against the selected private deployment. It never imports user-owned
browser code as root. The same SOCKS/TUN, protected DNS, UDP UoT v2 and BPF
policies apply to either browser. Missing LibreWolf is an error, not
permission to fall back to Firefox or the ordinary user installation.

LibreWolf keeps its native privacy defaults, including RFP and its cookie/session
retention behavior. The managed `user.js` overlay controls networking, protected
DNS, WebRTC (disabled), explicit HTTP/3 opt-in, the requested UI locale and
Downloads. It does not force changes to RFP or native cookie/session settings.
RFP may expose UTC and en-US to sites even when the profile requests a local time
zone or UI language. No shared `librewolf.overrides.cfg` is installed.

Clone, archive, encrypted backup, restore and transfer keep the browser type.
Cross-browser replacement is rejected. Firefox and LibreWolf have separate
update/rollback records and share only the private Flatpak store and required
runtime dependencies. Update either browser after a verified encrypted backup;
close all managed browsers before changing shared runtimes or cleaning unused
dependencies.

**Desktop qualification:** RC2 was exercised on Ubuntu/GNOME/Wayland:
independent Firefox and LibreWolf, protected SOCKS and TUN, HTTP/3 in
LibreWolf (operator-confirmed), failure isolation, recovery and disposable
storage round trips. A real LibreWolf component update/rollback could not
be exercised because no different signed remote commit was available at the
time. Track the exact final archive and remaining evidence in
[the 6.1 acceptance guide](LIBREWOLF-ACCEPTANCE.md) and
[issue #4](https://github.com/ezyhook/castom-firefox/issues/4).
One protected controller supports one installation; use a separate VM or
explicit in-place upgrade, not parallel activation on the same host.

## Network Tunnel visual resources

The Manager has a blue open-tunnel mark, Firefox profiles an orange flame,
and LibreWolf profiles a teal wolf mark. The artwork is original to this
project, not an official browser logo. The same browser identity drives the
profile list, current profile header, browser selector and desktop launcher;
runtime status is a separate GTK symbolic icon and text.

SVG masters, monochrome symbolic variants and 128-pixel transparent PNG
launcher resources live in `payload/app/ui/icons/`. Larger and smaller
exports may be produced from the SVG masters with the development-only
`experiments/visual/export_icons.py` helper (Inkscape), without adding runtime
dependencies. The app uses the PNG files locally and the supplied GTK
theme for action/status symbols. The stable Manager and generic Profile
icon names remain compatible; a missing browser selector means Firefox,
and malformed configuration receives the generic fallback icon, not
launch authorization. The stable Manager entry ID and profile Exec
commands do not change. Only exact previously shipped artwork may be
replaced in the private icon directory; unknown files are refused.

The Manager uses explicit-size GTK pictures for the browser list (40 px),
selected heading (48 px), selector (32 px) and About page (80 px Manager,
32 px browser components). Action and status icons remain theme-sized.

On Wayland, profile desktop IDs are qualified by the actual Flatpak app ID,
for example `org.mozilla.firefox.io.github.castomfirefox.Profile-demo.desktop`
or `io.gitlab.librewolf-community.io.github.castomfirefox.Profile-wolf.desktop`.
GNOME Shell requires the sandboxed app ID followed by a dot at the start of
a matching desktop ID. The browser requests the same identity without
`.desktop`; the entry publishes it as StartupWMClass. The launcher logs
the requested WINDOW_APP_ID before entering Flatpak and before Gecko exec.
The update replaces only this deployment's owned old profile entries,
leaving unrelated files, the Manager ID, profile data, Flatpak application
IDs, private buses and network namespaces unchanged. Previously pinned
profile favorites may need to be removed and pinned again once after
upgrading. The desktop operator confirmed the corrected GNOME dock icons
for the 6.1.1 source revision. Other desktop shells and browser builds may
associate windows differently; no Arch/Hyprland desktop acceptance is claimed.

## Application maintenance

Close Manager and all managed Firefox sessions before updates or deactivation.
Use the installer source/archive corresponding to the target release.

```bash
bash install.sh --check --project "$HOME/castom-firefox/instance"
bash install.sh --upgrade --project "$HOME/castom-firefox/instance"
bash install.sh --deactivate --project "$HOME/castom-firefox/instance"
bash install.sh --reactivate --project "$HOME/castom-firefox/instance"
```

| Command | Behavior |
| --- | --- |
| `--check` | Read-only payload, controller binding/artifact, private Flatpak and desktop checks. An intentionally disabled controller is a valid state only when its owned desktop launchers are absent. Host capability checks still apply. |
| `--upgrade` | Update the whole recognized layout-2 application and controller source revision, preserving `data/` and active/previous sing-box authorizations. |
| `--recover` | Resolve an interrupted application update from its verified journal and backups. |
| `--desktop` | Resynchronize manager and per-profile desktop entries for an enabled or running controller; use `--reactivate` after deactivation. |
| `--remove-launchers` | Remove this deployment's owned desktop entries without changing controller state. Foreign launchers and layout-2 icons are retained. |
| `--deactivate` / `uninstall.sh` | Stop and disable the controller, remove owned launchers, retain all application data and private Firefox. |
| `--reactivate` | Verify and re-enable the existing authorized controller, then restore launchers. |
| `--flatpak` | Prepare/repair only the private Firefox store; there is no ordinary-store fallback. |
| `--dependencies` / `--install-deps` | Display or explicitly install the platform dependency set. |

If a desktop write or removal fails after changing the controller state, the
operation reports an incomplete desktop phase rather than success. Resolve the
reported filesystem or lock error and retry the same `--deactivate` or
`--reactivate` command. A committed application update with incomplete desktop
publication retains its journal; use the same package with `--recover`. None of
these maintenance paths erase the private Firefox store or profiles.

### Updating earlier RC4 installations

The updater recognizes complete published source revisions, including the
cache-based revisions beginning with `402ef12`, `6308bd1` and `5c7b3c4`. It rejects
unknown or mixed source trees before replacing files. The compatibility scripts
`repair_polkit.py` and `repair_mounts.py` now call this same complete updater;
the order of those historical fixes no longer matters.

The update protocol is:

1. Verify the complete installed payload and the independently authorized root
   record; preserve the active and previous binary hashes.
2. Save old/new source snapshots under `data/state/install/application-updates/`.
3. Have the root helper durably record its state, stop and disable the controller.
4. Publish all application and controller source files, then authorize the
   complete new controller revision and restore the prior service state.
5. Verify the selected authorization and finish desktop integration.

If publication or root activation fails, the old files and service state are
restored. If the root commit succeeded but desktop publication was interrupted,
recovery finishes the new installation. Backups remain available for inspection.
Profile data, proxy/DNS catalogues, credentials and private Flatpak data are not
rewritten by this source update. Application recovery is distinct from the
component rollback operations in Manager's Updates section.

After a power loss or a retained recovery journal, use the **same reviewed
installer package**:

```bash
bash install.sh --recover --project "$HOME/castom-firefox/instance"
bash install.sh --check --project "$HOME/castom-firefox/instance"
```

Do not delete the user or root transaction journal to bypass a failed check.
Recovery refuses unrelated source edits and preserves their files and backups.

A very early RC4 using executable files under `/run/castom-firefoxd/trusted/`
needs the historical noexec compatibility transition before this updater.
Use the unmodified installer from commit
`402ef1214b192fb6a62d27417168d51ea9ff4b01` for `repair_noexec.py`, then return to
this release and run `--upgrade`. The current `repair_noexec.py` explains this
route and does not attempt to combine unrecognized intermediate revisions.
RC2/RC3 installations require a separate reviewed controller transition;
`--replace-legacy` is deliberately unavailable and does not remove their data.

## Manager behavior

Manager opens even when its controller is unavailable. A persistent limited-mode
notice shows the reason and a retry action. Local profiles, configuration,
Downloads and local diagnostics remain accessible. Starting or changing
profiles, backups and updates stays disabled until controller identity and
health are verified. An unreachable controller is never interpreted as an idle
browser session.

Profiles have independent home directories, locale, browser language, time zone,
proxy and DNS selections. They share one private Firefox/runtime installation
and one authorized sing-box binary version. Separate per-profile gateway
processes retain independent credentials and configurations.

A successful start reports an observed Firefox process with the expected UID
and network namespace. An early launcher exit or startup timeout reports a
failure and cleans up the attempted launch. Displaying an external IPv4 address
is best-effort; failure of the IP-display service does not prevent normal Firefox
startup. Network/BPF verification still must succeed.

**Disconnect network** leaves Firefox open without network access. Close the
browser before starting that profile again. Relay shutdown recognizes socat's
SIGTERM exit status and verifies that the services become inactive before
discarding session state. Each new session uses unique transient systemd unit
names; this avoids colliding with stopped units that systemd has not yet
unloaded. Root-owned session state under /run binds those names across a
controller restart, while launch guards still reject active orphan units. If an earlier version left stopped failed units,
update the application, close Firefox, and use **Disconnect network** once
(or `castom-firefox stop PROFILE`). Recovery requires no remaining profile
processes or BPF pins and resets only that profile's stopped failed units.

Updates offers Firefox/runtime and sing-box maintenance. Firefox update requires
a verified backup. Sing-box staging uses offline checks and one disposable
SOCKS and TUN trial before privileged activation. With no UoT profiles,
the updater can use any working catalogue proxy, even on a fresh install.
If any non-archived profile opts into UoT v2, the updater selects a SOCKS5
proxy assigned to such a profile and requires two STUN replies matching
the HTTPS exit IPv4. Failure blocks the update. The updater never retries
a failed controller request through another proxy. Rollback restores the
retained authorized binary and each UoT launch repeats the readiness checks.

## Experimental audio support (development branch)

The network development branch begins with optional per-profile audio. In the
Manager, stop the selected browser, edit its profile and select **Allow audio**,
then save and launch it again. Existing and new profiles default to disabled.
Clones and imported profiles require their own explicit permission. Local audio
requires the desktop user's PulseAudio or PipeWire-Pulse socket at
`$XDG_RUNTIME_DIR/pulse/native`. A missing socket or an unexpected sandbox
audio endpoint causes launch to fail, not a fallback to remote audio.

This is a host-integration permission, not an isolated output-only channel.
It may expose recording, microphone and monitor sources, and the audio server
becomes part of the trusted host boundary. It does not enable UDP, WebRTC or
HTTP/3, and no global Flatpak overrides are changed. See [SECURITY.md](SECURITY.md).

Before returning to the published RC4 application, disable audio in every
audio-enabled profile, including archived profiles (restore and disable before
archiving again). The older profile validator does not accept the optional
`audio` field. Backups made with this permission may likewise require the
development version. No release has been published for this development branch.

See [TUN-ROADMAP.md](TUN-ROADMAP.md) for the network design and acceptance gates.

## Experimental transparent UDP (development branch)

The default remains SOCKS/TCP-only. With a compatible development
controller, create or edit an idle catalogue profile, select **TUN** and
explicitly enable **UDP over TCP v2 (IPv4, experimental)**. Use only a
SOCKS5 upstream proven to accept sing-box UoT v2. Plain SOCKS5 support
does not imply UoT support. New and cloned/imported profiles default to
UDP disabled; changing the proxy requires an explicit UDP choice.

The TUN worker and host gateway carry UDP inside the existing TCP/Unix
relay chain. The host gateway remains strictly confined by its fixed
TCP endpoint BPF policy. Public numeric IPv4 UDP is allowed; local,
special-purpose and multicast targets, IPv6 UDP and external DNS/DoT,
mDNS and LLMNR UDP ports are rejected. On this branch, UoT profiles
also require an IPv4 policy rule in their own namespace. Linux prohibits
UDP to 169.254.0.0/16 before it enters the TUN stack, including port 53.
The controller checks for an explicit permission error at startup and
audits the rule while the profile runs. This requires iproute2 and kernel
support for the UDP protocol selector. Other port 53 traffic entering
TUN is intercepted for protected DoH. Before launching Firefox, the controller verifies two
real STUN exchanges with the same mapped IPv4 as the SOCKS HTTPS exit.
No fallback to native UDP, direct egress or silent TCP-only downgrade.
The result is a startup capability test, not a continuous liveness check
or proof of the operator's proxy/VPN outbound. The retained sing-box 1.14.8
activation and rollback to 1.14.9 passed the Ubuntu managed UDP checks;
downloading and accepting a new release is a separate gate.

### Experimental Firefox HTTP/3

Ubuntu development tests confirmed QUIC delivery over IPv4 TUN/UoT,
actual Firefox HTTP/3, controlled fallback to HTTP/2 with the same IPv4,
and HTTP/3 recovery after managed TUN failure and relaunch. These are
development-checkout results, not exact-archive desktop acceptance.
To try HTTP/3, edit an idle TUN/UoT profile and separately
select **Allow HTTP/3 (experimental)**. The equivalent create/edit option
is `--http3` (disable with `--no-http3`). It is off by default, including
existing UDP profiles, SOCKS and TCP-only TUN. Disabling UDP removes the
HTTP/3 opt-in; changing a proxy requires an explicit HTTP/3 choice if it
was enabled (the editor clears the checkbox on proxy changes).
Clones and imports never inherit the opt-in. The dashboard displays
configuration, not a negotiated protocol.

Only the managed Firefox HTTP/3 preference changes. WebRTC remains
disabled, the protected DNS settings and existing controller/BPF rules
are unchanged, and the browser may use HTTP/2 through the same confined
TCP path. The opt-in remains experimental until the exact candidate
archive passes the required desktop acceptance scenarios.
Before reverting to an older application payload without HTTP/3 support,
disable this setting in every enabled profile (including archived
profiles; restore, disable and rearchive). Backups containing the field
require an application that understands it. This does not change the
protected sing-box binary activation/rollback procedure.

See [TUN-ROADMAP.md](TUN-ROADMAP.md) for the network feature acceptance
history and [the desktop acceptance record](RELEASE-ACCEPTANCE.md) for
the archive-specific release gate.

## Architecture and storage

```mermaid
flowchart TD
    UI["GTK4 manager / CLI"] --> Core["Profiles, catalogues, backups"]
    Core --> RPC["UID-checked Unix socket"]
    RPC --> Broker["Root network controller"]
    Broker --> NS["Per-profile network namespace"]
    Broker --> Gateway["Restricted host gateway"]
    NS --> Firefox["Private Flatpak Firefox"]
    Firefox -->|"SOCKS mode"| Relay["Local SOCKS listener / Unix relay"]
    Firefox -->|"TUN mode"| TUN["tun0 / confined sing-box worker"]
    TUN --> Relay
    Relay --> Gateway
    Gateway --> BPF["Fixed TCP upstream / BPF restrictions"]
    Core --> Data["PROJECT/data"]
```

- **SOCKS (default):** the namespace has only loopback, with no external
  default route. Firefox uses the local SOCKS listener and Unix-socket relays
  to reach the restricted host gateway.
- **TUN (opt-in):** the namespace has only loopback and `tun0`, with default
  routes exclusively through the TUN worker according to the selected IP
  policy. The worker runs with its own DynamicUser and narrowly scoped
  namespace-local CAP_NET_ADMIN plus the TUN device. It reaches the same
  loopback TCP relay; Firefox does not receive those privileges or credentials.
  There is no host bridge, veth, NAT or direct upstream route in the namespace.
- **Host gateway:** a separate dynamic UID, pinned executable/configuration,
  fixed TCP endpoint and cgroup BPF/systemd IP restrictions are verified by
  the controller. An explicit UoT v2 profile carries permitted IPv4 UDP
  within the existing TCP relay path, not through a host UDP socket.

The controller verifies the expected hooks, worker identities and topology
before browser launch and periodically rechecks the policy. Loss of a network
component or a failed verification stops that profile's network without
switching Firefox to the host network. See [SECURITY.md](SECURITY.md) for
the threat model and limits.

| Data | RC4 path |
| --- | --- |
| Live profiles and browser homes | `data/profiles/` |
| Archived profiles | `data/archives/` |
| Proxy metadata and DNS presets | `data/proxies/`, `data/dns/` |
| Manager settings and controller configuration | `data/config/` |
| Private Firefox/OSTree installation | `data/flatpak/` |
| Reviewed controller source artifacts | `data/system/controller/` |
| Authorized active/previous/candidate sing-box bytes | `data/bin/<sha256>` |
| Source update journals and recovery snapshots | `data/state/install/` |
| Component update state | `data/state/updates/` |
| Encrypted backups, icons and application logs | `data/backups/`, `data/icons/`, `data/logs/` |

The normal Firefox and ordinary user/system Flatpak installations are not used
as fallback stores. Managed Firefox is `app/org.mozilla.firefox/x86_64/stable`.
Proxy passwords are stored through Libsecret rather than in catalogue JSON.
Passwords are excluded from backups and must be reassigned after transfer.
Historical archive member names remain stable for format compatibility; they
are not current on-disk directories.

Necessary host integration remains outside `data/`: the root-owned systemd unit
and Polkit policy, protected executable copies under `/var/cache/castom-firefoxd/`,
sockets/session state under `/run/castom-firefoxd/`, BPF pins under `/sys/fs/bpf/`,
and user desktop entries under XDG applications. Executable copies use `/var/cache`
because `/run` can be mounted `noexec`. Journald and Secret Service manage their
own storage. Root never writes into the user project or executes its mutable
Python files directly. The root-owned unit embeds an independently pinned
bootstrap and authorization record; verified bytes are materialized into the
protected cache. See [ROOT-RUNTIME.md](ROOT-RUNTIME.md) and
[DATA-LAYOUT.md](DATA-LAYOUT.md).

### DNS and proxy boundaries

The upstream proxy must expose an IPv4 endpoint. Proxy hostnames are resolved by
an explicit direct bootstrap DoH request to Cloudflare at `1.1.1.1`; there is no
system DNS fallback. Use a numeric proxy address to avoid that bootstrap request.
Browser destination DNS then follows the profile's selected DoH route through
its proxy. HTTPS proxies retain certificate hostname verification.

Dual IP mode concerns destinations reached through the proxy; it does not make
the host gateway IPv6-capable. IPv4 mode rejects IPv6 destinations. Plain SOCKS5
or HTTP authentication is not encrypted by those protocols. Management traffic
such as release metadata checks and bootstrap resolution is outside the browser
namespace. This is profile isolation, not a system-wide VPN or an anonymity
guarantee.

## Dependencies

The installer checks capabilities as well as package presence. It does not
change kernel security settings, compositor configuration or ordinary Firefox.

| Requirement | Purpose |
| --- | --- |
| Linux x86_64, Python >= 3.11, systemd >= 257 | Installer, controller, service sandbox including PrivatePIDs |
| cgroup v2 and mounted bpffs | Endpoint policy and BPF attachment verification |
| GTK4, PyGObject, Libsecret, user D-Bus, Wayland | Manager, credentials and desktop integration |
| Flatpak, OSTree, Bubblewrap | Private Firefox/runtime and offline binary checks |
| clang, bpftool, Linux/libc headers | Compile and verify the BPF program |
| iproute2, socat, curl with HTTP/2, util-linux | Namespaces, relays and network checks |
| GnuPG, Zstandard, rsync | Encrypted backups and retained compatibility tooling |
| sudo, Polkit/pkexec, CA certificates | Explicit administrative setup and verified downloads |
| xdg-utils, desktop-file-utils, GLib tools, locales | Desktop entries, diagnostics and profile locale checks |

The exact Ubuntu/Arch package mapping is in `installer.PKGS`. A Secret Service
provider such as GNOME Keyring must be configured by the desktop session.
Profile locales must exist on the host. A package-manager success alone does not
prove the host's Wayland, BPF or systemd capabilities.

The optional Flatpak **Clean up** action also needs `gnome-terminal`,
`alacritty` or `xterm` to display Flatpak's proposed removals and confirmation.
Only that action is disabled when no supported terminal is installed; profile
launch, component checks and updates do not need this terminal dependency in RC4.

## Development and release artifacts

From the source checkout, as a normal user:

```bash
python3 -B run_tests.py
python3 -B release_path_review.py
python3 -B build_release.py --output-dir ../release-artifacts
```

The runner recursively discovers test suites under `tests/`, runs them in
separate processes and reports every failure. The topical packages cover the
installer, runtime, network, browsers, storage, UI and release tooling. CI
separates current-product suites from `tests/legacy/` and runs an explicit
allowlist of seven root simulations. The legacy adapter stages its historical
inputs from `tests/legacy/compat/`; it does not run them twice. Immutable payload
fixtures are under `tests/fixtures/`. No tests or fixtures are shipped with
the application. `--test`, `--test-universal` and `--regression` are source-checkout
compatibility commands, not installed-application checks. Their three source-only
launchers retain the historical root filenames without duplicating test code.
See [tests/README.md](tests/README.md) in the source checkout for the layout
and individual suite commands.

The builder requires a clean committed source tree, reads tracked Git objects,
creates a deterministic installation archive, validates its contents and stages
its actual payload after extraction. Tests, fixtures, CI files and local data are
excluded. The archive, SHA-256 and receipt identify a candidate; they do not prove
that GTK, real Polkit, systemd, Firefox or fail-closed networking worked on a host.
Stable publication requires the exact-artifact acceptance in
[RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md).

| Source area | Responsibility |
| --- | --- |
| `installer.py`, `release_install.py`, `release_lifecycle.py` | Public entry point, installation and RC4 maintenance |
| `application_update.py`, `fresh_*.py` | Recoverable source updates and fresh preparation/activation |
| `system-setup.py`, `trusted_runtime.py`, `runtime-controller/` | Privileged authorization and protected runtime |
| `payload/app/core`, `ui`, `storage`, `transfer`, `updates` | Shipped application |
| `project_paths.py`, `manifest.json` | Layout contract and complete source revision fingerprints |
| `migrate.py`, `original/`, historical helpers | Explicit compatibility verification; not the default RC4 route |
| `tests/` | Development-only test suites, historical compatibility adapters and immutable fixtures |
