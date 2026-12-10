# Before the first public release

- [x] Maintainer selects GNU GPL version 3 for original userspace code.
- [x] Maintainer confirms publication rights and approves GPL-2.0-or-later for original BPF source; license scope and upstream notices documented.
- [x] Confirm RC3 migration on existing Ubuntu/GNOME installation (maintainer test on Ubuntu 26.04.1).
- [ ] Test fresh Ubuntu/GNOME installation, authenticated proxy, update and rollback, fail-closed and deactivation/reactivation.
- [ ] Test Arch/Hyprland on a separate system; do not claim support until verified.
- [ ] Review privileged bootstrap and packaging paths and run targeted regression tests for changed security-sensitive code.
- [x] Review the prepared source package and Git staged file list.
- [ ] Run an independent secret scanner on the exact staged snapshot before pushing; never publish from a live project directory.
- [ ] Validate CI on GitHub (the provided workflow is a proposed source test workflow, not an integration test).
- [ ] Publish a pre-release tag with checksums and documented known limitations, then stable only after validation.
