# Exact-artifact desktop qualification

This operator runner is development tooling, deliberately excluded from the
installation archive. It does not publish releases or certify CI results as
desktop acceptance. Use the clean checkout and SHA-256 from the candidate's
successful GitHub Actions artifact receipt. The final-version payload is
`6.0`, but its ordinary builder receipt remains `channel: candidate` until
real acceptance is complete.

## Existing Ubuntu/GNOME/Wayland laptop

Keep the source checkout, deployment and private evidence directory separate.
Use a pinned detached worktree if your development checkout contains changes
or has advanced beyond the selected commit. Build with the normal candidate
builder, or obtain the verified archive from the corresponding CI run.

```bash
umask 077
python3 -B build_release.py --output-dir "$WORK/artifact"

python3 -I -B experiments/release/qualify.py \
    --project "$HOME/castom-firefox/instance" \
    --archive "$WORK/artifact/castom-firefox-6.0-${COMMIT:0:12}.tar.gz" \
    --sha256 "$ARTIFACT_SHA256" --commit "$COMMIT" \
    --work-dir "$WORK/report" --tester maintainer --mode upgrade
```

Set `COMMIT` and `ARTIFACT_SHA256` to the exact approved values, and create
the private `WORK` parent outside the checkout/deployment first. The runner
requires a real Ubuntu GNOME Wayland session and a normal desktop user. It
compares the archive byte-for-byte with the selected Git objects, verifies
its digest, extracts its reviewed members into a fresh private directory and
uses that installer, not the live checkout installer. It checks full installed
payload identity and protected controller source identity. The working proxy
services and other profiles are not edited or stopped. All must be closed
before application maintenance; intentional faults target only two newly
created randomly named acceptance profiles. Use their exact printed names.

The runner requests `CONTINUE` before operations that require manual
preparation. Operator observations use `p` (all listed observations passed),
`f` (failed), `i` (inconclusive), `n` (not run) or `q` (pause). Never
answer `p` for an unavailable result. The fallback helper has its own
90-second response prompt. The terminal does not request proxy credentials,
backup passwords or public IP addresses. Supply disposable test credentials in
Manager only. Choose unused gateway ports; preserve the real upstream
configurations. Use the UoT-capable SOCKS5 and an independent TCP-only control.

The runner sequences installation checks, the reversible global deactivate and
reactivate operation, real desktop observations, default configuration checks,
disposable profile backup/archive/restore/portable import and confirmed
deletion, UoT/TCP comparison, UDP policy and incompatible-upstream tests,
actual browser H3/H2 and selective fallback, four isolated network-unit
faults with previous-generation retirement, host-route/firewall/DNS/override
comparison, component checks, and reboot recovery. Some observations cannot
be automated safely: the actual browser and GTK results, real Secret Service
credentials, audio tests, actual upstream loss, new component downloads,
and interruption of a real update. The script asks for explicit observations;
an unavailable prerequisite remains unverified. Never deliberately crash an
update on a data-bearing installation.

The global deactivation stage tries to restore the initial enabled state even
if the disabled-phase check fails. For an interrupted application update it
prompts for recovery using the exact same candidate. A real different sing-box
activation can replace the retained previous binary slot: the runner warns
before this step, requires the original active to remain retained, and requires
rollback to the original active digest. Unless this is acceptable or a new
compatible download is available, mark the component scenario not run.
The runner never initiates a reboot. At the reboot stage it saves the boot
identity, pauses, and requires the operator to reboot and rerun the identical
command; a same-boot resume cannot pass. It also never automatically deletes
any profile or user backup.

Resume by repeating the identical command with the same report directory.
Successful checks are retained; failed/not-run/inconclusive checks may be
retried. An inconclusive or failed prerequisite pauses rather than continuing
network faults on an uncertain state. If interrupted after a network fault,
close only the acceptance browser and confirm idle before relaunching it. If
deactivation or component rollback is incomplete, the runner prompts to restore
the original enabled/active state before proceeding. When finished, choose
whether to keep the disposable profiles for retries or delete ONLY the
printed acceptance profiles and their acceptance archives. After confirmed
cleanup this report is closed; use a different report directory for further
tests.

## Fresh installation is a separate real scenario

The privileged controller binds one deployment to one UID. Do not remove or
replace the laptop's working controller to make a clean-install test appear
to pass. The laptop upgrade run therefore leaves `fresh-install` unverified.
Run the same archive with `--mode fresh` on a disposable Ubuntu/GNOME/Wayland
system or VM without an installed controller, selecting a **nonexistent**
deployment path under a private owned parent, with ordinary Firefox/store
available for comparison. The fresh mode refuses an existing controller or
target on first use and does not erase any installation. The VM also permits
actual failed/interrupted-update and missing-audio-socket tests without
endangering the primary installation. A clean install is not inferred from an
offline plan, source test or an upgrade.

## Evidence and gate

- `state.json` contains resumable local state (including test names, hashes
  and boot identity); **keep private**.
- `private.log` records tool output. It may contain local paths or operational
  details; do not send it unreviewed.
- `summary.json` is printed at pause/completion. Share only this file/output
  after reviewing it. It has the artifact identity, platform, operator and
  the 17 required aggregate statuses plus individual step statuses, not
  raw proxy settings, addresses, tokens, passwords or screenshots.
- Status 75 means incomplete/paused. A failed or unavailable check never
  becomes `passed` based on a prior development checkout. The runner cannot
  independently observe a GNOME desktop; manual observations are operator
  attestations. No automatic stable publication is performed.

Evidence from the laptop and a separate Ubuntu/GNOME test system may be
reviewed together only if their full archive hashes match and the final record
identifies both environments and the actual evidence for each scenario.
Do not merge an unknown or failed result into a passing attestation. Once all
17 scenarios are demonstrated, prepare `release-acceptance.json` separately.
It is excluded from the shipped archive. Freeze shipped files (including
documentation) after selecting the archive; changing any included byte changes
its hash and invalidates exact-artifact acceptance. A final version in the
payload is not permission to tag or publish it: the stable builder still
requires the complete acceptance record for the exact archive SHA-256.
