# Release checklist

## Release scope

The current release path creates or updates a layout-2 installation. Automatic
migration of existing profile/Flatpak data is not part of this release.
Existing data must be retained. Compatibility readers and explicit legacy
maintenance remain separate from the current installation path.

Ubuntu/GNOME/Wayland is the primary target for the first release.
Arch/Hyprland remains experimental until separately accepted; it does not block
the Ubuntu release and must not be described as verified support.

## Source readiness

- [ ] Run `python3 -B run_tests.py` on the exact candidate commit. The runner
  discovers every runnable suite under `tests/`, isolates suites in separate processes, and
  reports all failures. Review skips rather than counting them as passes.
- [ ] Pass the explicit temporary-filesystem root simulations in CI.
- [ ] Pass `python3 -B release_path_review.py`. This verifies source syntax,
  payload/original manifests, controller pins and canonical paths. Reviewed
  compatibility, XDG and temporary paths are informational.
- [ ] Confirm the default install and all public maintenance commands use
  the current layout. Do not substitute legacy `universal.install` tests.
- [ ] Review changes and scan the tracked source for credentials and live data.

## Verified installation artifact

- [ ] Select the final version before exact-artifact desktop qualification.
  Build it as a candidate first (without `--stable`); a final version string
  alone does not signify stable acceptance. Keep the published 6.0 and prerelease tags unchanged.

- [ ] Build from a clean committed checkout with
  `python3 -B build_release.py --output-dir ../release-artifacts`.
- [ ] Keep the archive, SHA-256 file and receipt identifying the source commit.
  The builder reads Git objects, excludes development/live data and verifies
  an extracted archive by preparing the real installation payload.
- [ ] Verify a second build is byte-identical. Inspect the package inventory
  when its selection rules or production module layout change.
- [ ] Confirm the release archive includes required installer/helper modules,
  `original/`, licenses and notices, and excludes fixtures and test code.

## Desktop acceptance and publication

- [ ] Use the consolidated qualification runner in `experiments/release/`
  against the pinned archive. Keep incomplete scenarios open and record actual
  fresh installation separately from in-place upgrade.

- [ ] Complete the scenarios in [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md)
  using this archive on Ubuntu/GNOME/Wayland, including the explicit audio,
  network-default, managed TUN, UoT v2, UDP policy, HTTP/3 recovery and
  protected UoT component-update gates, plus the 6.1 engine-specific checks.
  Add Arch/Hyprland only when
  promoting it from experimental to declared supported status.
- [ ] Retain the environment, operator, date and logs for each declared supported system. Record
  failures and untested steps explicitly. Mocked tests do not satisfy this step.
- [ ] If desktop acceptance is incomplete, publish only a clearly labelled
  candidate/pre-release with the exact known limitations.
- [ ] For stable, use a final version and an acceptance record matching the
  archive SHA-256. `build_release.py --stable --acceptance release-acceptance.json`
  rejects prerelease versions and incomplete/mismatched acceptance.
- [ ] Review tag, release notes, checksums and support claims before publishing.
  Freeze all shipped bytes once the candidate is selected; an included
  documentation change also invalidates the tested hash. Only unshipped
  acceptance/evidence may be added without changing the tested archive.

CI uploads verified build artifacts; it never creates a GitHub Release or tag.
A stable-shaped tag (`v6.0`, `6.0`, `v6.0.1`) also requires the acceptance record
in CI. Source readiness, artifact integrity and desktop acceptance are distinct
results; none may be presented as evidence for another.
