# Castom Firefox 6.0 — release candidate

**Publication status:** candidate, not an accepted stable release.

Castom Firefox is an independent GTK4 application for running separate Firefox
profiles through explicitly configured proxies. Each managed profile has its own
browser home, network namespace, locale, time zone and DNS selection. Profiles
share a private Firefox/Flatpak runtime and one centrally authorized sing-box
binary. Ordinary Firefox and its Flatpak installation are not used as fallback
stores.

This candidate consolidates the 6.0 installer stabilization and TUN/UDP
development work. The release archive contains the final-version 6.0 payload;
the candidate designation describes the qualification status, not another
application version.

## Highlights

- **Recoverable installation and maintenance.** A separate layout-2 project
  contains application data under `data/`. Recognized RC4 installations can be
  upgraded without moving profile data, the private Firefox store, catalogues
  or active/previous sing-box authorizations. Unknown or mixed payloads are
  refused. A journaled application upgrade has an explicit recovery command.
  Deactivation removes owned launchers and disables the controller without
  erasing user data; reactivation verifies and restores it.
- **GTK4 profile management.** Independent homes, profile-specific time zone,
  locale, language, proxy, DNS and IP settings; desktop launchers and Downloads
  actions; guarded start/stop transitions; local diagnostics when the
  controller is unavailable; credentials stored through Secret Service.
- **Protected network controller.** Root-owned systemd authorization,
  source/binary verification, per-profile namespaces, separately confined
  workers/gateways and cgroup BPF endpoint restrictions. Launch and periodic
  checks verify the configured network topology. Loss of a required component
  shuts down the affected profile's network without switching to host access.
- **SOCKS and managed TUN.** SOCKS/TCP-only remains the default. TUN is an
  explicit alternative for compatible deployments, with controlled routes
  through a namespace-local worker and the existing relays. Protected DNS
  traverses the selected proxy; no direct browser egress is intended.
- **Experimental IPv4 UDP over TCP v2.** Explicit opt-in for a compatible
  SOCKS5 upstream. UoT carries permitted public IPv4 UDP inside the confined
  TCP path. Local/special-use/multicast destinations, IPv6 UDP and disallowed
  resolver traffic are restricted. Startup requires matching STUN/HTTPS
  IPv4 evidence. HTTP/3 is a separate experimental opt-in; WebRTC remains
  disabled. There is no native UDP ASSOCIATE fallback.
- **Experimental audio.** Optional per-profile access to the local audio
  server, disabled by default. Audio access may permit recording as well as
  playback; the desktop audio server becomes part of the trust boundary.
- **Centralized component maintenance.** Separate Firefox/runtime and
  sing-box update paths; a verified rollback target; protected sing-box
  candidate trials before privileged activation and an explicit rollback
  operation. UoT profiles require the corresponding transport proof.
- **Profile storage and transfer.** Encrypted backups, archives, restore
  and portable transfer; validation of archive structure, catalogue integrity,
  profile locks and recovery markers. Proxy passwords are not included in
  portable backups or transfers and must be reassigned through Secret Service.

## Platform and dependencies

The primary qualification target is Ubuntu / GNOME / Wayland on x86_64.
Arch Linux / Hyprland remains experimental. The application requires Python
3.11 or newer, systemd 257 or newer with PrivatePIDs, cgroup v2 and bpffs,
GTK4/PyGObject, Libsecret, Wayland and user D-Bus; a configured Secret Service is
needed for authenticated proxies. It uses Flatpak, OSTree, Bubblewrap, clang,
bpftool, iproute2, socat, curl with HTTP/2, util-linux, GnuPG, Zstandard, rsync,
sudo/Polkit, locale and desktop integration tools. The installer checks actual
capabilities and lists missing distribution packages. See [README.md](README.md)
for the architecture and complete dependency table, and [SECURITY.md](SECURITY.md)
for the trust boundary and limitations.

Upstream proxies require an IPv4 endpoint. Plain HTTP/SOCKS5 proxy
authentication is not inherently encrypted. Management and hostname-bootstrap
traffic is outside the browser namespace; use a numeric upstream address
to avoid bootstrap hostname resolution. Profile isolation is not a system-wide
VPN, a guarantee of anonymity, a defense against a compromised host or an
independent security certification.

## Installation and upgrade

Download the named installation archive and its corresponding checksum from
the release assets, not an arbitrary development checkout or GitHub's
automatically generated source ZIP. Verify the SHA-256 before extraction.
Review the installer before authorizing privileged setup.

For a new installation, use a physical user-owned private parent directory
and a separate deployment path. In the extracted installer:

```bash
umask 077
mkdir -p -m 700 "$HOME/castom-firefox"
bash install.sh --plan --project "$HOME/castom-firefox/instance"
bash install.sh --install --project "$HOME/castom-firefox/instance"
bash install.sh --check --project "$HOME/castom-firefox/instance"
```

For a recognized layout-2 RC4 deployment, close Manager and all managed Firefox
windows, back up important data and pass its actual existing path:

```bash
bash install.sh --upgrade --project /absolute/path/to/existing/project
bash install.sh --check --project /absolute/path/to/existing/project
```

Use the same reviewed package with `--recover` after an interrupted application
update; do not remove recovery journals to bypass guards. Automatic migration
from RC2/RC3, arbitrary deployments and multiple independent privileged
controllers is not part of this candidate. See the README for the historical
early-RC4 noexec transition and more details. Do not mix installer revisions.

To deactivate without deleting profiles or private Firefox, close all managed
windows and run `bash install.sh --deactivate --project PATH`. Use
`--reactivate` with the same project to restore the controller and owned
desktop entries. Component rollback is distinct from application recovery.

## Qualification status

The source regression, reviewed privileged simulations, source/package
integrity, reproducible artifact and extracted installer plan passed in
[GitHub Actions run 52098706215](https://github.com/ezyhook/castom-firefox/actions/runs/52098706215).
The plan is read-only and not a real clean installation. Development-network
evidence and partial desktop observations do not constitute full desktop
acceptance of the exact archive. In particular, clean installation, complete
storage/transfer and the remaining exact-artifact acceptance gates are not
certified in this candidate. TUN/UoT/HTTP3 and audio retain their stated
opt-in restrictions; no validated Arch/Hyprland support is claimed.

The normal candidate builder deliberately reports
`desktop_acceptance: not-attested`. Do not describe this build as stable or
complete the acceptance record based on assumptions. See
[RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md).

## Artifact identity

- Source commit: [`39c3d98fa4007c83a38bc53ac7e1b50e06ebe45e`](https://github.com/ezyhook/castom-firefox/commit/39c3d98fa4007c83a38bc53ac7e1b50e06ebe45e)
- Installation archive: `castom-firefox-6.0-39c3d98fa400.tar.gz`
- SHA-256: `28b74356e8cc00e1da9b81b58359dc8e2cf5577c859955f767f267dd32fc21f8`
- Archive inventory: 109 regular files; upstream Firefox/runtime and sing-box
  executables are obtained separately, not bundled.

Original userspace, installer, controller, documentation and artwork use
GPL-3.0-only; the specified original BPF source uses GPL-2.0-or-later.
See [LICENSE](LICENSE), [LICENSE-STATUS.md](LICENSE-STATUS.md) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Upstream software retains its
own licenses and trademarks. Castom Firefox is not affiliated with Mozilla.
