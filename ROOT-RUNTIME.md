# CF-011 — persistent project artifacts and protected runtime

**Status: implementation prototype, not an installed controller.** The current RC4
installer still selects the legacy application layout with the old external stores. CF-012 includes tested layout-2 userspace consumers, but does not publish the layout marker. This
work does not modify the live application, its profiles or its system service.
It is a release blocker until the new storage contract, controller/admin and
migration are integrated and verified. Do not manually install the rendered
unit against the RC3 controller: the existing daemon still has legacy paths.

## Required contract

The project's physical path is selected by the user. No fixed home subdirectory
is allowed. All persistent application-owned data, settings, third-party
artifacts and installed private Firefox/OSTree data belong under `data/`.
The target contract in `project_paths.py` is shared with the read-only migration
inventory. The root bootstrap has an independent, fixed mapping and never imports
that user-side module with privilege.

| Role | Persistent target | Trusted runtime target |
| --- | --- | --- |
| `LIB` | `data/system/controller/` | `/run/castom-firefoxd/trusted/controller/` |
| `BASE` | `data/` | `/run/castom-firefoxd/trusted/` |
| `BIN` | `data/bin/<approved-sha256>` | `/run/castom-firefoxd/trusted/bin/sing-box` |
| `CONF` | `data/config/controller.json` | `/run/castom-firefoxd/trusted/controller.json` |
| previous binary | `data/bin/<previous-approved-sha256>` | `/run/castom-firefoxd/trusted/bin/sing-box.previous` |
| BPF object | compiled from verified `filter.c` | `/run/castom-firefoxd/trusted/controller/filter.o` |
| `UNIT`, `DROP`, `SERVICE` | systemd configuration, root-owned | systemd-managed |
| `RUN` | none | `/run/castom-firefoxd` |
| `PIN` | none | `/sys/fs/bpf/castom_firefoxd_v55` |

The existing path grammar still restricts the physical project path to ASCII
letters, digits, dot, underscore, slash and hyphen. Support for spaces and
Unicode needs safe systemd/desktop quoting and controller validation changes.

## Trust model

Root-owned ownership of a leaf is insufficient if an unprivileged user can
rename or replace an ancestor. Do not run `python3` on `project/data/system`
from a privileged service, even after `chown root`. The dynamic gateway UID is
also intentionally prevented from reading the project and user home.

The proposed root-owned systemd unit contains an independently reviewed bootstrap
and the exact authorization record: desktop UID, physical project, controller
source hashes, controller configuration digest and approved active/previous
sing-box digests. The bootstrap bytes must match a pin in the explicitly
approved installer before the unit is rendered. The trust record is not a
secret, does not contain proxy credentials, and cannot be loaded from a mutable
project `EnvironmentFile=`. The systemd unit is the durable root trust anchor.
Root authorization changes require explicit privileged operations.

`trusted_runtime.py` implements the following isolated primitive:

1. Walk the physical project and `data/` with directory descriptors and
   `O_NOFOLLOW`; require private, user-owned data directories.
2. Open each fixed artifact with `O_PATH` first; verify it is a regular private
   file owned by the configured user with a single link, and bounded size.
   Reopen the pinned inode through `/proc/self/fd`, verify its identity and
   metadata, read the bytes and compare SHA-256 to the trusted record. Reject
   modified files, symlinks, hardlinks, special files and wrong owners/modes.
3. Check that the config is exactly the authorized UID/project, and that
   approved sing-box files are Linux amd64 ELF. Do not execute those binaries.
4. Check every ancestor of the runtime path is a root-owned, non-writable
   physical directory; serialize with the protected update lock. Create a
   root-only staging directory, write the verified bytes using fixed modes and
   compile BPF from the protected source (not from the project).
5. Publish the entire trusted runtime directory using Linux `renameat2` with
   `RENAME_NOREPLACE` or `RENAME_EXCHANGE`, preserving a complete old copy on
   prepublication verification/compile failure. Invalidate previous trial
   evidence before publication. Never write into the user project as root.

The candidate unit embeds the reviewed bootstrap in `ExecStartPre`, does not
use a shell or a user-controlled `EnvironmentFile`, and points `ExecStart` at
protected runtime code. `RequiresMountsFor` accounts for the project filesystem
and BPF mount. Runtime copies are recreated from authorized bytes at service
startup. If the project is missing or the bytes do not match, service startup
fails closed. Runtime failure handling and controller restart with active or
interrupted sessions still require end-to-end testing.

## Remaining integration and security review

- Version the new application and independent controller source pins. Update
  every installer, live-check, daemon, admin and UI path consumer together.
  The current `system-setup.py`, controller/admin and application still use
  the legacy paths. The old root source pins remain unchanged; CF-012 preserves the RC3 user-source hashes separately.
- Prepare all persistent artifacts as the desktop user; verify the initial
  download and source pins before root authorization. Do not trust a checksum
  merely because it occurs in the user-writable data directory.
- Adapt stage/trial/activation/rollback to content-addressed binaries. Only an
  explicitly approved, verified trial may authorize a new active hash; retain
  the previous hash for rollback in protected systemd metadata. Serialize with
  broker and administrator locks, reconcile restart/crash state, and never let
  root write to a user-controlled parent. The prototype alone does not provide
  safe persistent update activation.
- Preserve the existing dynamic UID gateway sandbox, BPF hooks, fail-closed
  checks and mount-alias protection. The explicit `/mnt/home` safeguard is a
  portability review item, not something to remove without an equivalent.
- Migrate profile/archives/catalogs/Flatpak/UI/backup/update/install data as
  described in `DATA-LAYOUT.md`. Preserve backup wire names, profile IDs and
  regenerate managed absolute Downloads preferences only after validation.
  Retain legacy stores until post-migration verification and rollback review.
- The desktop keyring, desktop registration, OS-installed dependencies and
  host journald are explicit host integration exceptions. Do not put plaintext
  passwords in `data/` or copy the host keyring. Revisit project-local encrypted
  credentials only with an independent, reviewed vault implementation.
- Inspect real Flatpak host writes and actual GNOME/Hyprland behavior. A static
  source scan and fixture tests cannot prove actual on-disk write confinement.

## Verification scope

`test_trusted_runtime.py` tests pinned reads, malicious path/file substitutions,
wrong digests, wrong owner/mode, previous binary verification, unit rendering and
protected runtime publication. The root-only tests use a private temporary
`/run` directory; compilation is mocked and no real BPF object is loaded or
service started. The unit was syntax-checked using `systemd-analyze verify`.
The non-root CI run skips three root-only cases. Local root simulation covers
those three cases separately. No production service or system config is changed.

`release_path_review.py --details` lists remaining known source path references;
`RELEASE-CHECKLIST.md` and the tag CI gate explicitly block release readiness
until all migration/integration and actual target-system checks are complete.
