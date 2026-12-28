# Contributing

Keep source checkouts separate from live installations. Use synthetic test data
and reserved documentation addresses (RFC 5737 / RFC 3849). Never commit profiles,
proxy catalogs, Keyring exports, backups, logs, local Flatpak data or binary builds.

Run `python3 -B run_tests.py` and `python3 -B release_path_review.py` as a normal
user from the source checkout. The runner recursively discovers suites under
`tests/`, executes them separately and reports every failure. Place new tests
in the relevant package; see [tests/README.md](tests/README.md). CI also runs an explicit allowlist of temporary
filesystem root simulations. Historical payload fixtures remain immutable and
are excluded from release archives. Live systemd, eBPF, GTK, Flatpak and
fail-closed checks require a target desktop environment; source tests do not
attest them. See `RELEASE-ACCEPTANCE.md` for exact-artifact acceptance.

Keep the payload and its integrity manifest synchronized when changing production
sources. The root-controller source pins must be reviewed together. Avoid changing
security policy merely to make a test pass.

Contributions to original userspace code must be compatible with GPL-3.0-only.
Contributions to the BPF source must be compatible with GPL-2.0-or-later.
Do not submit third-party code or assets without identifying their origin,
license and required notices. BPF license scope is defined in
[LICENSE-STATUS.md](LICENSE-STATUS.md).
