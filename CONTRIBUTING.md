# Contributing

Keep source checkouts separate from live installations. Use synthetic test data
and reserved documentation addresses (RFC 5737 / RFC 3849). Never commit profiles,
proxy catalogs, Keyring exports, backups, logs, local Flatpak data or binary builds.

Run `bash install.sh --test` and `bash install.sh --regression` as a normal user
from a clean source checkout. The regression harness uses temporary directories;
it excludes three obsolete historical installer tests. Live systemd, eBPF, GTK,
Flatpak and fail-closed tests require a disposable Linux desktop environment.
Do not run privileged installation or migration tests on a production host.

Keep the payload and its integrity manifest synchronized when changing production
sources. The root-controller source pins must be reviewed together. Avoid changing
security policy merely to make a test pass.

Contributions to original userspace code must be compatible with GPL-3.0-only.
Contributions to the BPF source must be compatible with GPL-2.0-or-later.
Do not submit third-party code or assets without identifying their origin,
license and required notices. BPF license scope is defined in
[LICENSE-STATUS.md](LICENSE-STATUS.md).
