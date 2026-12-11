# Protected runtime and project-local artifacts (CF-011 / CF-014 / CF-015)

**Status: layout-2 fresh root handoff implemented; not selected by OneShot.**
`runtime_stage.py` prepares independently pinned artifacts as the desktop user.
`system-setup.py` now verifies them and implements an explicit fresh root install
transaction and exact unit/runtime verification. `runtime-controller/daemon.py`
uses the protected runtime, the canonical application launcher and a neutral BPF
pin directory. The old payload controller and exact RC3 pins remain unchanged
for compatibility. Do not manually activate the candidate on a live installation:
locked legacy migration, Flatpak relocation and real service/update acceptance
are still release blockers. CF-015 implements protected sing-box updates and
rollback. No real service has been started in the test environment.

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
| candidate | `data/bin/<candidate-sha256>` | `/run/castom-firefoxd/sing-box.candidate` |
| bootstrap | `data/system/controller/bootstrap.py` | `/run/castom-firefoxd/trusted/controller/bootstrap.py` |
| BPF object | compiled from verified `filter.c` | `/run/castom-firefoxd/trusted/controller/filter.o` |
| `UNIT`, `DROP`, `SERVICE` | systemd configuration, root-owned | systemd-managed |
| `RUN` | none | `/run/castom-firefoxd` |
| `PIN` | none | `/sys/fs/bpf/castom_firefoxd` |

The existing path grammar still restricts the physical project path to ASCII
letters, digits, dot, underscore, slash and hyphen. Support for spaces and
Unicode needs safe systemd/desktop quoting and controller validation changes.

## Trust model

Root-owned ownership of a leaf is insufficient if an unprivileged user can
rename or replace an ancestor. Do not run `python3` on `project/data/system`
from a privileged service, even after `chown root`. The dynamic gateway UID is
also intentionally prevented from reading the project and user home.

The root-owned layout-2 systemd unit contains an independently reviewed bootstrap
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

The layout-2 unit embeds the reviewed bootstrap in `ExecStartPre`, does not
use a shell or a user-controlled `EnvironmentFile`, and points `ExecStart` at
protected runtime code. `RequiresMountsFor` accounts for the project filesystem
and BPF mount. Runtime copies are prepared from authorized bytes at service startup. An
exact protected copy (including compiled BPF checksum) is reused on restart;
replacement is refused while session markers, managed services, processes in
managed namespaces, or BPF pins remain. Empty, recognized managed namespaces
may remain after a normal stopped session. If the project is missing or the bytes do not match, service startup
fails closed. Runtime failure handling and controller restart with active or
interrupted sessions still require end-to-end testing.

## CF-015: protected sing-box update transaction

The layout-2 CLI and GUI select the protected administrator at
`/run/castom-firefoxd/trusted/controller/admin.py`, not a user-owned script or
legacy external installation. The installed bootstrap is itself a pinned source
artifact. The protected administrator checks the exact systemd unit, selected
fragment, absence of drop-ins, active service and authorized project/UID before
changing authorization. Candidate bytes are verified from the fixed
`data/bin/<sha256>` path; only the user publishes files there. Root never writes
into the project.

1. User preparation verifies the official archive digest and offline candidate
   version/configurations and publishes an immutable-by-convention hash-named
   blob (existing conflicting bytes are refused, not overwritten).
2. Explicit sudo `stage SHA256` copies the pinned bytes into protected runtime
   and invalidates earlier trial evidence. The broker runs the candidate with
   the existing DynamicUser and BPF policy and writes root-only proof after
   cleanup, binding the candidate hash to the current authorization record.
3. Explicit sudo `activate SHA256` requires valid, unexpired proof and verifies
   both the proposed active and retained previous binary in the project.
   `rollback` swaps the two already-authorized hashes without granting a new
   authorization. No automatic deletion of older blobs is performed.
4. An exclusive administrator lock prevents new broker starts until the
   transaction completes. The update lock serializes idle checks, service stop
   and atomic replacement of the root-owned systemd unit. Release the update
   lock before starting systemd, since its bootstrap takes that same lock.
   Verify the exact protected files and API hashes after startup. For ordinary
   failures, restore the old unit and verify restart; if recovery fails, report
   the retained authorization rather than claiming success.
5. The single atomic unit is the persistent trust anchor. A process or power
   interruption leaves either the old or the new fully authorized record.
   On boot only that record is materialized; if an interruption left systemd
   using stale loaded unit metadata, administrator review, daemon-reload and
   a start of the selected unit may be required. Both approved hash-named
   blobs and all pinned source/config artifacts must remain intact. Missing or
   changed approved bytes fail closed, not a fallback to an arbitrary binary.

The tested reboot is a fresh temporary runtime reconstruction, not a physical
reboot or live gateway test. Real service restart, network proof, interruption
recovery and rollback on both target desktops remain release acceptance items.

## Remaining integration and security review

- Integrate the implemented fresh root handoff and user staging into OneShot
  and the locked legacy migration transaction. The new controller, bootstrap
  and root verification use separate reviewed pins. The existing legacy branch
  is retained until migration; no active controller is replaced automatically.
- Integrate initial offline binary checks before root authorization and verify
  the complete installation, including the private Flatpak and launchers.
  Never trust a checksum merely because it occurs in user-writable data.
- Exercise the implemented content-addressed update transaction with a real
  service, real protected trial, restart/power interruption and rollback. Verify
  administrator lock behavior and recovery on the actual host, not just fixtures.
- Preserve the existing dynamic UID gateway sandbox, BPF hooks and fail-closed
  checks. CF-017 replaces the layout-2 gateway's fixed workstation mount path
  with kernel mount-coordinate masks. The controller resolves the user home and
  project, includes standard private roots and nested mounts, and maps private
  filesystem coordinates onto bind aliases. A full non-system private volume
  is masked where its mount root is known. Unsupported mask syntax and overlap
  with required system directories cause refusal rather than partial masking.
  The launch-time private regions are retained for the session; before opening
  the BPF gate and in the periodic audit, the broker reads the gateway mountinfo
  and checks O_PATH fdinfo mount IDs and host-mask inode identities. A missing
  baseline, visible alias or topology change during inspection fails closed.
  This covers mount-coordinate aliases, not arbitrary independently copied data,
  snapshots, unrelated network mounts or unrecognized overlay arrangements.
  Same-source Btrfs subvolume coordinates are included; other backing-store
  relationships are not inferred. Real systemd mount namespace and mount
  propagation acceptance must still be verified on the supported systems.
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
The non-root CI run skips four root-only cases. Local root simulation covers
those cases separately. `test_runtime_setup.py` exercises the actual pinned
controller source handoff, user staging, exact unit, rejection of a legacy
controller, failure rollback, canonical launcher and locked update RPC.
`test_runtime_update.py` verifies pinned candidates, authorization-bound proof,
atomic authorization policy, simulated service rollback, protected locks and
fresh runtime reconstruction. No production service or system config is changed.

`release_path_review.py --details` lists remaining known source path references;
`RELEASE-CHECKLIST.md` and the tag CI gate explicitly block release readiness
until all migration/integration and actual target-system checks are complete.
