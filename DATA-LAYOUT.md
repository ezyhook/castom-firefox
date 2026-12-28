# Application data layout

RC4 uses an explicit layout-2 marker at `data/state/install/layout.json` with
`{"layout":2}`. Fresh preparation publishes it together with a private data tree
and an installation marker. The marker selects storage; it does not authorize
privileged execution. `project_paths.py` and its deployed copy share the same
userspace mapping. The root bootstrap uses its own independently pinned mapping.

The deployment is separate from the source checkout. Default selection is a
sibling `instance/`, with an existing sibling `rc4/` retained for compatibility;
all public installer commands use that same selection. An explicit `--project`
is preferred when maintaining more than one source checkout.

## Persistent data

| Contents | Directory |
| --- | --- |
| Profiles and their private browser homes | `data/profiles/` |
| Archived profiles | `data/archives/` |
| Pending deletions | `data/state/deleted/` |
| Proxy metadata / DNS catalogue | `data/proxies/`, `data/dns/` |
| User settings / controller binding config | `data/config/` |
| Encrypted backups / profile edit recovery | `data/backups/` |
| Component update downloads and records | `data/state/updates/` |
| Independent Firefox and OSTree store | `data/flatpak/` |
| Application source update snapshots/journal | `data/state/install/` |
| Reviewed root controller source inputs | `data/system/controller/` |
| Content-addressed sing-box artifacts | `data/bin/` |
| Global cache/download/log/icon directories | `data/cache/`, `data/downloads/`, `data/logs/`, `data/icons/` |

Managed data directories are physical, private and user-owned. A malformed
layout marker never silently falls back to legacy paths. Simultaneously writable
old and new managed roots are refused. Profile HOME, downloads, caches and
browser data remain within the selected profile.

Encrypted backup member names such as `profiles-v4` and `archives-v4` remain
wire-format compatibility values. They are mapped to current live paths through
the layout contract and do not require old directories in a new deployment.
Secret Service passwords are not copied into catalogue JSON or backups.
Each authenticated proxy has its own secret reference. A catalogue change
syncs the replacement file and its parent directory before retiring the old
secret. If the replacement is visible but directory sync fails, both
credentials are retained and the operation reports uncertain durability;
inspect the catalogue before retrying. Backup verification and selective
extraction reject file/ancestor conflicts, duplicate manifest fields and
unsupported member types. Portable imports reject unresolved profile edits
using both historical and current marker names.
User-selected export/backup destinations remain explicit user actions.

## Host-managed exceptions

Systemd units, Polkit policy, root-protected executable cache, session sockets,
network namespaces and BPF pins belong to the host's integration paths.
Journald and Secret Service own their storage. Desktop entries are published to
the selected user's XDG applications directory. Layout-2 launcher PNGs are
installed in `data/icons/`, including distinct Firefox and LibreWolf profile
icons. The Manager and generic fallback identifiers remain stable. SVG
masters stay in the application payload; desktop sync retains unrelated,
unknown or modified icon files rather than overwriting them.
The protected executable cache is `/var/cache/castom-firefoxd/`, while volatile
session state is `/run/castom-firefoxd/`. Root does not write into the project.
See [ROOT-RUNTIME.md](ROOT-RUNTIME.md) for the full authority boundary.

## Installation and maintenance scope

Fresh installation creates empty data. An application update replaces only a
recognized complete source revision and fixed controller source artifacts,
retaining profiles, catalogues, binaries and private Firefox data. Its source
snapshots and durable journals support interrupted-update recovery. Deactivation
removes owned launchers and stops the controller without deleting data.

Legacy RC2/RC3 inventory, staging and Flatpak-relocation helpers remain explicitly
separate compatibility code. They are not invoked by the default release path;
automatic migration of historical live user data is not part of this release.
Their frozen fixtures exercise compatibility without relabeling current source
as an old application. `original/` remains required by the retained package
verifier and must not be deleted merely because a fresh installation does not
perform rollback to RC2.

`--data-plan --project PATH` is an advisory legacy inventory. It does not
acquire offline locks, authorize a migration or prove filesystem/database
integrity. Source consistency is checked by `release_path_review.py`; the gate
has no permanent “always blocked” rule. Real installation, networking and
recovery acceptance remains separate and tied to the exact release archive.
