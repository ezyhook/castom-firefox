# Changelog

## 6.0 — selected release candidate (not stable)

- Prepared the final-version 6.0 payload with recognized RC4 in-place upgrade
  compatibility and actual installed-version reporting. The required complete
  payload fingerprints, user data and protected component authorizations are
  retained.
- Added opt-in managed TUN, IPv4 UDP over TCP v2, per-namespace UDP destination
  restrictions and experimental HTTP/3 with a confined TCP fallback; preserve
  SOCKS/TCP-only defaults and disabled WebRTC. Optional audio remains explicit.
- Hardened runtime lifecycle and controller requests: strict transient-unit
  retirement and session verification, safe rollback/recovery and bounded
  network startup checks.
- Hardened storage and GTK lifecycle: durable catalogue replacement before
  retiring credentials, archive/transfer validation, safe profile locks and
  atomic profile publication, verified desktop entries and operation-owned
  Manager transitions.
- Consolidated exact-artifact acceptance into a resumable operator runner;
  separate source/CI results, historical development evidence and actual
  desktop acceptance. The stable gate remains unchanged.
- See [release notes](RELEASE-NOTES-6.0.md) and
  [publication handoff](RELEASE-PUBLICATION-6.0.md) for the frozen candidate,
  verified CI receipt, installation instructions and known limitations.
  No stable release or replacement of the published RC4 tag is implied.

## RC4 release stabilization

- Preserve the exact previously published RC4 payload inventory in the release manifest, allowing recognized installations to upgrade without source-revision false negatives.
- Preserve a valid earlier private Firefox rollback target if a failed Flatpak update does not change the installed commit; retain the new rollback target if the deployment did change or its state cannot be confirmed.
- Verify reversible controller deactivation/reactivation, retained configuration checksums and the journaled application upgrade on the existing Ubuntu host; full archive-specific acceptance remains outstanding.
- Fix transient-unit name reuse after a stopped session: each new profile session gets a protected, random unit-name generation; detect active orphan units, retain journal lookup across generations, and keep the original stopped-unit recovery guards.
- Fix stopped socat relays retaining failed state and blocking the next profile launch; verify inactive units before session cleanup and support guarded recovery through the existing Stop action.
- Reject duplicate proxy names during catalogue restore before changing either live catalogue; preserve existing proxy entries during application upgrades.
- Remove obsolete tool-window version labels, complete update-page translations and explain optional Flatpak cleanup dependencies.
- Record the maintainer's successful Ubuntu/GNOME upgrade, installation check and basic Firefox profile use separately from remaining desktop acceptance.
- Unified public RC4 installation, checks, desktop integration and reversible deactivation.
- Added whole-revision source updates with root/user journals and interruption recovery, preserving profiles and authorized binaries.
- Kept Manager available for local diagnostics during controller outages and removed personal proxy defaults.
- Added bounded proxy preflight before one protected update trial.
- Made normal IP-display lookup optional and confirmed Firefox process startup before reporting success.
- Moved historical update implementations into test fixtures; restored complete CI coverage and deterministic candidate packaging.
- Updated architecture/dependency documentation; desktop acceptance remains separate from source test results.

## CF-017 - mount-coordinate isolation (development)

- Derive private mount masks from kernel mount coordinates instead of a fixed
  workstation path. Preserve the launch-time private regions, inspect the
  gateway mount namespace and verify mount IDs before opening the BPF gate and
  during periodic checks. Fail closed on overlapping system paths, unexpected
  namespace identity or a changing topology during verification.
- Cover bind aliases, nested mounts, Btrfs subvolume coordinates and retained
  namespace mounts in fixture tests; check fdinfo against the live kernel table.
  Actual systemd namespace acceptance remains a release blocker.
- Fix CF-016 migration test fixtures that inherited non-private directory modes
  under the CI runner umask; do not relax production privacy checks.

## CF-016 — private store relocation and compatibility names (development)

- Stage the independent Flatpak store with link, ACL, xattr, metadata and SHA-256
  verification, OSTree fsck and deployed-ref identity checks; retain originals.
- Centralize historical storage and archive wire identifiers; use neutral
  core paths and explicit legacy-only constants in the root setup helper.
- Use a pure gateway configuration model for offline validation, test parity
  with the protected controller and reject old version identifiers in canonical
  modules. Preserve exact historical payload hashes.
- Add actual rsync tests and a local-only real Flatpak/OSTree fixture to CI.
  Final migration publication and OneShot activation remain blocked.

## CF-015 — persistent sing-box authorization (development)

- Store candidate executables by SHA-256 in `data/bin/`; stage only pinned
  bytes in protected runtime, and bind successful trial proof to the current
  controller authorization. Keep the existing offline and BPF gateway checks.
- Add protected administrator stage/activate/rollback operations. Atomically
  replace the root-owned systemd authorization, retain active and previous
  hashes, serialize broker starts and restore the old unit on failed startup.
- Rebuild both authorized binary copies on restart; allow retained empty
  namespaces but refuse live processes, managed services or BPF pins.
- Select runtime update paths in the CLI and GUI for layout 2; retain legacy
  paths solely for legacy deployments. OneShot still selects layout 1.
- Test real staged files, proof binding, lock ordering, mocked service rollback
  and simulated reboot materialization. Real service acceptance remains open.

## CF-014 — protected controller handoff (development)

- Add actual layout-2 controller and independent source/bootstrap pins. Use
  the canonical `app/core/launch-netns.sh`, project-local persistent artifacts,
  protected `/run` execution and a neutral BPF pin root.
- Implement user-only staging and explicit fresh root setup/verification; root
  writes only the systemd trust anchor and protected runtime. Retain the old
  controller and its pins for migration compatibility.
- Reuse an exact verified runtime at restart; refuse to replace it with managed
  sessions, namespaces or pins present. Record the compiled BPF checksum.
- Persistent sing-box update authorization and legacy migration remain blocked;
  OneShot still does not activate layout 2. Tests simulate service operations.

## CF-012 — versioned user storage and verified staging (development)

- Route profiles, archives, catalogues, preferences, backups, transfer,
  launchers and independent Flatpak through one versioned data-path contract.
- Preserve exact RC3 source compatibility; refuse mixed revisions and implicit
  layout switching. Layout 2 remains disabled in OneShot until integration.
- Read legacy encrypted snapshots and introduce layout-2 snapshot metadata
  without renaming archive members; verify and regenerate managed preferences.
- Prepare private verified copies of known user roots, without moving or deleting
  source files. Flatpak/OSTree and privileged authorization remain pending.
- Block legacy sing-box admin operations in layout 2 and remove fixed home
  binary fallback. Add targeted userspace and staged data conversion tests.


## 6.0-rc4 installer candidate (application remains 6.0-rc3)

- Add a default interactive installation action and a read-only `--plan`.
- Detect Ubuntu/Arch and Wayland desktop capabilities; query missing distro packages.
- Pin the upstream sing-box v1.14.8 archive digest and size; extract only the verified executable.
- Preserve the independent Flatpak, offline sandbox, BPF compilation and privileged helper.
- Resume known staged installations without replacing user data; verify controller ownership.
- Require a new installer invocation after an Arch full package upgrade.
- Add focused orchestration tests. Real desktop installation remains unverified.
- CF-007: explain unsafe Git checkout permissions and document cloning with a
  restrictive umask; keep read-only planning and strict ownership checks.
- Environment detection verified on the existing Ubuntu 26.04.1 / GNOME / Wayland
  installation after normalizing checkout permissions.
- CF-008: default to the physical checkout, stage fresh installations in place
  without overwriting existing files, and recognize a verified live parent.
  Recover exact interrupted initial staging. Reserve `/data/` in Git ignore rules;
  RC3 data paths are unchanged pending a separate migration.
- CF-009: resync manager and profile desktop entries on a verified existing
  RC3 installation; verify every generated launcher and its absolute icon and
  command paths after synchronization.
- CF-010: document the full data layout audit, add a read-only `--data-plan`
  inventory and exclude legacy/deletion data from Git. No migration yet.
- CF-011: adopt the project-relative target path contract, audit remaining
  production path references and add a release gate. Test a pinned runtime
  materializer for controller source, config and approved sing-box binaries:
  persistent artifacts in `data/`, root-protected copies in `/run/`, trust
  anchored in the root-owned systemd unit. This prototype is not yet selected
  by the installer; controller integration, update rollback and data migration
  are still required.
- Keep the entire RC3 application payload and manifest unchanged.

## 6.0-rc3 (pre-release)

- Unified staged installer, dependency checks and reversible deactivation.
- RC2 application layout and independent Firefox Flatpak preserved.
- DynamicUser gateways, cgroup BPF, periodic audit and warning-level relay logging.
- Publication preparation: neutral test fixtures, legacy Python bridge permission
  compatibility, repository documentation and exclusion rules.
- Existing Ubuntu 26.04.1 / GNOME migration validated on the maintainer's system,
  including concurrent profiles, controlled gateway failure and recovery, and
  encrypted backup creation and extraction. Fresh Ubuntu and Arch/Hyprland
  installations remain unverified. No stable release is claimed.
- GPL-3.0-only approved for original userspace code and GPL-2.0-or-later
  approved for original BPF source. Full license texts and scope documented.

### CF-013 — version-neutral application paths (candidate)

- Generate manager, profile and context-action commands using the canonical
  application dispatcher rather than the versioned desktop bridge; remove
  the version suffix from newly generated icon paths.
- Use neutral creation locks, edit markers and backup transaction names in
  layout 2; retain legacy lock identities until an actual migration.
- Preserve the exact CF-012 source fingerprint for existing deployments.
- Extend release review to report versioned paths; legacy controller bridge
  removal and layout activation remain outstanding.
