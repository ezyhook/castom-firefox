# Before the first public release

- [x] Maintainer selects GNU GPL version 3 for original userspace code.
- [x] Maintainer confirms publication rights and approves GPL-2.0-or-later for original BPF source; license scope and upstream notices documented.
- [x] Confirm RC3 migration on existing Ubuntu/GNOME installation (maintainer test on Ubuntu 26.04.1).
- [ ] Test fresh Ubuntu/GNOME installation, authenticated proxy, update and rollback, fail-closed and deactivation/reactivation.
- [ ] Test Arch/Hyprland on a separate system; do not claim support until verified.
- [ ] Review privileged bootstrap and packaging paths and run targeted regression tests for changed security-sensitive code.
- [x] Review the prepared source package and Git staged file list.
- [x] RC3 independent secret scan reviewed before public source push (three verified SHA-256 false positives).
- [ ] Scan the changed RC4 source snapshot before publishing; never publish from a live project directory.
- [x] RC3 source CI passed on GitHub (not an integration test).
- [ ] Validate RC4 CI on its development branch.
- [ ] Test the RC4 pinned release download, offline sandbox, fresh installation and restart/resume on real Ubuntu and Arch Wayland systems.
- [ ] Publish a pre-release tag with checksums and documented known limitations, then stable only after validation.
