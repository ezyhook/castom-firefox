# CF-010: data layout audit and migration requirements

Status: CF-012 implements the versioned userspace path consumers and a verified,
non-publishing preparation of legacy user data. The installer remains on the
legacy layout and refuses to activate layout 2 until privileged runtime,
Flatpak/OSTree relocation and the final recovery transaction are integrated.
The original RC3 source hashes remain accepted as one complete known revision;
mixed source revisions are refused. See [ROOT-RUNTIME.md](ROOT-RUNTIME.md).

## Required storage contract

The physical project directory is chosen by the user. For new installations it is the source checkout; a verified nested checkout uses the existing parent deployment. No fixed home subdirectory, user name, mount point or second application directory is required. Application-owned persistent user data must be beneath `project/data/`, private to the desktop user. The project root and executable sources stay separate from writable data. No user-data symlinks are introduced to simulate relocation. `data/` is excluded from Git.

| Current persistent location | Destination | Consumers and invariants |
| --- | --- | --- |
| `profiles-v4/` | `data/profiles/` | `profile.py`, `backend.py`, `manage.py`, `proxies.py`, `desktop_entries.py`, `updates.py`, `update_ui_backend.py`, `backup.py`, `transfer.py` and profile UI; existing browser HOME, profile preferences, ports, names, proxy IDs and DNS snapshots must survive. |
| `archives-v4/` | `data/archives/` | maintenance, proxy references, validation, backup, transfer; archives retain original profile identity. |
| `deleted-v4/` | `data/state/deleted/` | `profile_delete.py`; preserve interrupted deletion data, do not automatically delete it. |
| `proxy-catalog/` | `data/proxies/` | `proxies.py`, backup/restore; preserve catalog IDs and Secret Service references. `Catalogue.assigned()` currently infers profile roots from its own parent's path. |
| `dns-catalog/` | `data/dns/` | `dns_catalog.py`, backup/restore; preserve validated catalogue and lock. |
| `backups/` | `data/backups/` | `manage.py`, `helpers.py`, `backup.py`, backup UI, transfer, clone, update UI; include configuration history and incomplete private staging. |
| `$XDG_CONFIG_HOME/castom-firefox/` (default `~/.config/castom-firefox/`) | `data/config/` | `ui_state.py`, `manager_shell.py`, `cf_i18n.py`, `updates.py` use `manager-state.json`, `layout-state.json`, `language.json`, `update-preferences.json`. Never move unrelated configuration. |
| passwd-home `~/.local/share/castom-firefox/flatpak/` | `data/flatpak/` | `private-flatpak.py`, `launch-netns.sh`, `installer.py`, `check.py`; preserve OSTree repository and runtime identity, isolation and all no-fallback checks. |
| `v5.7/stage/` | `data/state/updates/` | `updates.py` and installed root `admin.py`; includes update operation lock, staged sing-box, and `firefox-private-previous.json`. Only the stage moves; historical source files stay code. |
| RC3 protected controller source under `/usr/local/lib/castom-firefoxd-v57/` | `data/system/controller/` | Verify each independently pinned source before copying to root-only `/run/castom-firefoxd/trusted/controller/`; compile BPF only from that copy. |
| RC3 sing-box binaries under `/usr/local/lib/castom-firefox/bin/` | `data/bin/<sha256>` | Content-addressed approved active/rollback binaries; protected execution copies are under `/run/`; pin changes only after authorized trial. |
| `/etc/castom-firefoxd-v52.json` | `data/config/controller.json` | Root-owned systemd metadata binds exact configuration digest, UID and physical project; mutable data does not grant authorization. |
| `fresh-install.json` | `data/state/install/fresh-install.json` | `installer.py`, `universal.py`, `system-setup.py`; marker schema and trusted verification must agree. Checkout staging marker needs separate crash recovery. |

New profile-specific caches, downloads and XDG directories are already rooted in the profile HOME and follow its new location. Reserve `data/cache/` and `data/downloads/` for application-owned global cache/downloads if implemented. User-selected backup/export destinations are an explicit user action, not an implicit secondary application data store.

Historical `profiles/`, `v4`, `v5.*` sources, old test directories and unknown files are not assumed to be disposable data. Their contents and consumers must be identified before migration. `profiles/` is still consulted by legacy port checks. `deleted-v4/` and `profiles/` are now ignored at repository root; the existing recursive ignore rules continue protecting `profiles-v4/`, archives and backups. Never publish from an unreviewed live project.

## Security boundaries and exceptions

- **Legacy RC3 only:** trusted code and binaries currently reside under `/usr/local/lib/` and the controller config under `/etc/`. The target replaces those persistent stores with `data/system/controller/`, `data/bin/` and `data/config/controller.json`. The root-owned systemd unit is the trust anchor; pinned bytes are verified and copied to protected `/run/castom-firefoxd/trusted/` before execution. Root must never import or execute a user-writable module directly or write into a user-controlled project path. The unit/drop-ins, sockets, process coordination and BPF pins remain systemd, `/run/` and `/sys/fs/bpf/` resources. Systemd/journald logging is host-managed, not an application file. This candidate bootstrap is tested in isolation but NOT active in OneShot. Do not write proxy credentials into logs.
- Secret Service credentials remain in the system keyring until an independently reviewed encrypted project-local vault is available. The catalog contains references, not passwords. Do not move or export the whole desktop keyring.
- XDG desktop entries and installed icon integration are external registration, not a second store of profiles. Source images are in the application. GNOME favorites and Hyprland launcher/compositor configuration remain user-controlled. `desktop_entries.py` must enumerate `data/profiles/` after migration; all `Exec` targets and context-menu actions must point to the deployed application (not `github/payload/`). Verify the selected GIO entry and PNG decoding on GNOME where available.
- Flatpak may maintain host-side integration/cache directories. Verify actual writes with a real installation and browser launch rather than assuming `FLATPAK_USER_DIR` alone covers them. Do not touch ordinary Firefox or its Flatpak store. The host may maintain keyring, desktop and OS logs outside the application by design.
- The current root broker has an additional `/mnt/home` denial/verification rule for known private bind-mounted volumes. It also denies the actual home/project. Preserve that existing protection; generalize only with verified mount-alias detection, never remove it to make another distro pass.

## Required implementation order

1. Introduce a single project-relative path contract for deployed userspace, shell entry points and installer. The privileged helper must use its own trusted equivalent, not import user code. New runtime paths must not silently fall back to the old profile directory. `-I` launchers require explicit trusted local import paths or an independent fixed-path calculation. All paths must remain physical, owned and safe; current broker grammar restricts absolute paths to ASCII letters, digits, dot, underscore, slash and hyphen. Supporting arbitrary spaces/Unicode needs a separate safe systemd/desktop argument handling change.
2. Separate legacy and target source integrity manifests; update application version and source digests as a deliberate release. `installer.inspect`, `migrate.verify_package`, `system-setup.py` root pins, and tests currently bind the RC3 payload. Do not weaken those checks or overwrite a modified installed tree.
3. Prepare verified, offline migration. Stop manager, browser sessions and update operations. Use existing session/update/profile/catalog locks in the established order; privileged idle checks must include namespaces, BPF pins and run markers. Refuse ambiguous directories, unsafe ownership, symlink ancestors, mounted subtrees, unfinished edits, deletion leftovers, and source/target conflicts. Inventory is advisory, not a lock or migration authorization. Revalidate under locks before writing. Retain recovery state and original data until final verification. Use no-replace operations; cross-filesystem Flatpak migration needs a verified copy preserving links, xattrs, modes, OSTree integrity, deployment paths and sufficient space. Same device does not guarantee atomic rename across bind mount boundaries. Never recursively dereference or strip symlinks from OSTree. Do not delete the source on partial copy or cancellation.
4. Migrate profile and archive managed preferences, not just folders. `profile.preferences()` embeds the absolute active-profile Downloads path in `user.js`; `manage.verified_files()` expects that path even inside archives. Validate old config/DNS/user.js before migration, then regenerate only managed preferences with the new active-profile HOME. Preserve ordinary Firefox data, cookies, user data and original IDs. Recovery backups and pending edit markers must be compatible with the new layout. Review persistent absolute Firefox paths and avoid arbitrary global text replacement inside browser databases.
5. Keep existing encrypted backup member names (`profiles-v4`, `archives-v4`, `proxy-catalog`, `dns-catalog`, `settings`, `sources`) distinct from filesystem paths. Current `castom-firefox-backup-1` manifests contain the project path and `transfer.source_config()` reconstructs the old profile HOME. Add a validated layout discriminator/version and old-format support; verify, extract, restore and import old snapshots without trusting arbitrary archive paths or weakening managed preference checks. New snapshots must restore to the intended active layout. Do not include Flatpak runtime cache or keyring secrets accidentally.
6. Integrate the pinned-runtime candidate with the controller and protected sing-box admin staging path, with explicit root verification of old and new trusted code and recoverable rollback. Persist approved binary hashes in root-owned systemd state; a restart must materialize only the authorized active/previous binary. Do not enable the prototype by itself. Keep the existing hash, offline sandbox, protected trial and activation policy. Do not pass an arbitrary user-controlled path to privileged executable loading. Update all stage/rollback record consumers together. The old `~/main/bin/sing-box` compatibility paths in historical update/platform checks are not appropriate for a fresh universal installation.
7. Complete fresh installation and migrate existing data with explicit consent and recovery. Update all markers, launchers, backup destinations, and application source verification in the same versioned transaction. Ensure a rerun is idempotent and does not recreate legacy paths. Arch's full system upgrade may still require an explicit rerun/reboot. Verify Ubuntu/GNOME and Arch/Hyprland on actual supported environments, without requiring virtualization.

## Read-only inventory now available

`./install.sh --data-plan` reports the 13 known source/target locations and metadata conflicts without opening file contents or creating any files, locks, permissions, directories or privileged changes. It detects unsafe top-level managed roots/files, symlink paths, separate device IDs, mounted data subtrees, conflicting paths and selected interrupted legacy states. It does not recursively validate all profile files, check actual controller ownership or live locks, query keyring, verify database integrity, or prove that unknown data is absent. A successful inventory is **not** permission to migrate. Application data access and OneShot behavior remain unchanged by CF-010.

## Acceptance checks for the future migration

- All actual profile creation/list/edit/clone/archive/restore/delete and desktop launcher enumeration use the same `data/profiles/` and `data/archives/` roots; no mixed layout writes.
- Proxy assignment and deletion enforce references in both active and archived profiles. DNS and all UI settings survive.
- Old and new encrypted backups: correct password, wrong password, manifest/digest verification, restore/import, active/archive paths, failure rollback. Downloads paths are correct after migration; unrelated Firefox remains unchanged.
- Flatpak store/deployment/runtime identity and all sandbox preflight checks pass; no ordinary Flatpak fallback. Actual host writes are checked.
- sing-box stage/trial/activate/rollback and controller verification work with trusted root sources; eBPF, namespace, private volume, fail-closed and recovery protections are unchanged.
- Interrupted migration, both roots present, unsafe path, different filesystem, disk full, active sessions, modified source and rollback scenarios stop safely without deleting original data. Upgrade and deactivation retain `data/`; no Git tracking of sensitive files.
- No need to repeat the previous manual RC3 functional tests before the actual migration is implemented. Automated regression is the baseline; target platform checks remain distinct from container unit tests.

## Release gate (CF-011)

`python3 -B release_path_review.py --details` inventories source references in active entry points and payload files. The check is intentionally nonzero while storage migration and privileged integration remain incomplete. Tag CI runs this gate; passing ordinary development tests does not mean release readiness. Static matches include backup wire names and legitimate system integration and require explicit review rather than blind replacement.


## CF-012 implementation

- `project_paths.py` is the shared path contract; the identical file is shipped
  under `payload/app/core/` and checked by the tests. No automatic selection
  based on `data/` existence. The test-only layout-2 marker is
  `data/state/install/layout.json`; a malformed or mixed layout fails closed.
  The current installer never publishes that marker and explicitly refuses
  layout-2 installations pending the remaining integration.
- Actual profile/maintenance/catalogue/desktop/preferences/backup/transfer/
  Flatpak path consumers select the same layout. In layout 2, `.desktop`
  registration remains under XDG applications, but its PNG icon path is inside
  `data/icons/`. The private Flatpak launcher derives its store from the same
  contract, still verifies deployment paths and does not fall back to ordinary
  Firefox. Old XDG icon copies are not automatically removed in this stage.
- Backup format 1 remains readable. Layout-2 snapshots use format 2 with an
  explicit layout discriminator, while tar member roots remain unchanged.
  Restore/import validates the original managed preferences before regenerating
  the managed Downloads path; unrelated browser data stays intact. Existing
  legacy on-disk recovery records still require review before final migration.
- `data_migration.stage_user_data` is an internal non-root staging primitive,
  not a live migration command. The future coordinator must hold all offline
  locks. It copies known user-data roots and settings into a private temporary
  stage, verifies bytes, modes, group, xattrs and source inode stability, rejects
  links/special files/mounts/conflicts, and regenerates only managed profile and
  archive preferences. It does not publish `data/`, copy Flatpak/OSTree,
  authorize root artifacts, validate every historical recovery record, query
  secrets or remove source files. It always cleans its own temporary stage.
- The old sing-box admin interface is explicitly unavailable in layout 2;
  privileged staging, activation and rollback must use the reviewed trusted
  runtime in the next integration. No fallback to a user home sing-box binary.
- `test_storage_v2.py` exercises actual modules in a disposable project,
  profile creation/archive/restore, proxy references, generated desktop entries,
  the private Flatpak wrapper, real encrypted snapshots and legacy managed
  preference conversion. `test_data_migration.py` tests verified preparation
  and refusal/cleanup on unsafe or interrupted inputs. No real service or live
  user data is used.

### CF-013: version-neutral active paths

New launchers call `app/ui/desktop_action.py` directly. The new generator
uses a version-neutral XDG icon directory in layout 1; layout 2 uses
`data/icons/`. Layout 2 uses
`data/profiles/.create.lock`, `.edit-pending` within an individual profile,
`data/backups/profile-configs/`, and `restore-*`, `archive-*`, `catalog-*`
transaction directories. A retained profile rollback in layout 2 uses a
`profiles/` directory, not the snapshot member name `profiles-v4/`.
All cooperating operations share the same creation
lock. Layout 1 keeps the old lock and recovery names until migration commits;
old snapshot member names are wire-format identifiers, not active paths.
The staging copy removes the obsolete creation-lock file, never the live one,
and refuses pending edits with either marker. Historical recovery data is
preserved, not silently rewritten. The pinned legacy root controller still
requires its `v5.5/launch-netns.sh` bridge; the final controller must use
`app/core/launch-netns.sh` directly and the final installation must not deploy
versioned compatibility directories. Release remains blocked.

### CF-014: protected controller handoff

`runtime_stage.py` prepares the controller source, canonical configuration and
content-addressed binary under the private staged `data/` tree. The independent
root pins in `system-setup.py` authorize only those exact bytes. The implemented
fresh root action writes only the systemd unit and prepares trusted runtime
copies; it refuses an existing controller or mixed legacy layout. The new daemon
uses the canonical network launcher and neutral BPF pin root. No layout marker
is published by these changes; the user migration, Flatpak relocation and
real service/update acceptance remain required before OneShot switches layouts.

### CF-015: content-addressed sing-box updates

The layout-2 update UI and CLI publish verified candidates to `data/bin/<sha256>`.
Only the protected administrator can change the active and previous hashes in
the systemd trust anchor after a successful authorization-bound trial. The
protected candidate, proof and execution copies live under `/run/`; the persistent
source/config artifacts and both approved binaries stay in `data/`. The legacy
admin is not used for layout 2. See `ROOT-RUNTIME.md` for the transaction and
remaining live acceptance requirements. OneShot does not enable layout 2 yet.

### CF-016: verified private Flatpak staging

The data staging coordinator now calls `flatpak_migration.stage_store()` for a
present legacy store. This copies the entire repository and deployments with
rsync archive, hardlink, ACL and xattr preservation. A separate inventory hashes
regular file contents once per inode and compares the relative hardlink groups,
symlink targets, ownership, mode, nanosecond mtime and xattrs. Source and target
refs, active commits, origins, deployment locations and remotes are compared;
`ostree fsck` checks the copied repository without repair options. The source
store is never removed or renamed. The method is deliberately conservative:
foreign ownership, special files, privileged mode bits, external parent repos,
absolute links to the old store, nested mounts or failed metadata comparison
block migration. The offline lock contract still applies.

The release gate still requires publication and rollback coordination, and real
Firefox/runtime validation after final relocation. Filesystem copies are tested
locally with real rsync; Flatpak/OSTree command behavior is separately exercised
by a synthetic deployment fixture in CI. Actual host writes and full Firefox
launch on Ubuntu and Arch remain acceptance tasks.

Legacy wire identifiers are centralized in the path contract. The exact
historical controller and recovery roots remain available for compatibility,
not as new-layout paths. A canonical-module regression check rejects the old
identifiers specified in the maintenance review.
