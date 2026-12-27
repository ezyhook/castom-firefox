# 6.1 release-candidate acceptance

Status: **6.1-rc2 — source candidate, desktop acceptance pending**.
The frozen 6.0 release/tag and its controller authorization are not modified.
The existing 6.0 network implementation and accepted test evidence provide the
baseline; this procedure focuses on the changed engine, storage and maintenance
boundaries. It is not a retrospective rerun of the 6.0 fault matrix.

The offline experiment on Ubuntu proved the local portal path with a visible
LibreWolf window and nested private-store Glycin decoders. This is not yet a
managed RC2 desktop acceptance. The production guard, simultaneous Firefox
control, generation cleanup and actual HTTPS/DNS behavior must be confirmed.

The Ubuntu operator subsequently installed the reviewed RC2 payload and
controller, retained the authorized sing-box pair, and reported that both
LibreWolf and Firefox opened and worked. The first inline status probe
stopped at the intentionally omitted default SOCKS `network_mode` field;
it did not establish the concurrent control or guarded decoder evidence.
The qualification helper now uses the canonical default and verifies the
actual generation-scoped portal context and decoder proof files.

## Preconditions

- Ubuntu/GNOME/Wayland, x86_64; normal desktop user; active sudo and Polkit.
- A clean checkout of the exact reviewed candidate commit on
  `develop/librewolf`, separate from the deployed installation.
- One existing layout-2 Firefox TUN profile with UDP off (the default name in
  the test is `release-test`), a working UoT-capable SOCKS5 proxy, network
  connectivity to signed Flathub and enough disk space for LibreWolf.
- Close the Manager and all managed browsers before upgrading or maintaining
  Flatpak. Make a verified encrypted backup before changing the deployment.
- A single trusted controller authorizes a single project. To leave an
  installed 6.0 deployment completely intact, use a separate Ubuntu VM or host.
  The interactive command below upgrades the chosen deployment **only after
  the operator types UPGRADE**; it does not touch any GitHub release or tag.
  No automatic profile conversion or migration is performed. Existing
  configurations without a browser field still mean Firefox.

## One interactive qualification

From the reviewed checkout:

```bash
umask 077
python3 -I -B experiments/release/qualify_librewolf.py \
    "$HOME/main/castom_firefox/rc4" \
    --firefox release-test \
    --librewolf lw-rc-test \
    --clone lw-rc-copy \
    --artifact-dir "$HOME/main/castom_firefox/6.1-artifacts"
```

If RC2 is already installed and the existing disposable LibreWolf SOCKS
and Firefox TCP-only TUN windows are running, resume without reinstalling:

```bash
python3 -I -B experiments/release/qualify_librewolf.py \
    "$HOME/main/castom_firefox/rc4" \
    --firefox release-test --librewolf lw-rc-test --clone lw-rc-copy \
    --artifact-dir "$HOME/main/castom_firefox/6.1-artifacts" \
    --resume-installed
```

This checks the exact installed payload and controller, builds a candidate
archive but does not install it, uses the existing test profile, and continues
only the outstanding engine-specific qualification. The clone name must be
unused. Add `--portal-only` for a read-only active-session/portal check, with
no archive build, upgrade, profile edit or forced network failure. The resume
receipt explicitly records `source-resume` rather than claiming that this
deployment was installed from the new archive.

If the operator already confirmed the SOCKS browser check and closed
LibreWolf, keep that profile in SOCKS mode and Firefox running. Add
`--resume-after-socks` to the same resume command to continue from cleanup
without relaunching the SOCKS browser. This explicitly attests the previous
operator observation; the script recovers the last verified portal generation
from the current boot journal and refuses to proceed unless its units and
private portal runtime are retired. SOCKS intentionally retains its empty
loopback-only namespace; TUN must remove its namespace. Both require idle
units, no remaining namespace processes, no session or BPF resources, and no
private portal runtime. The receipt distinguishes resumed SOCKS acceptance
from a fresh check. Do not use this option if the previous SOCKS check failed
or the test profile was edited after closing it.

If network, fail-closed and recovery checks already passed but final cleanup
was not confirmed, close both browsers and Manager and keep their settings
unchanged. Resume with `--resume-installed --resume-after-network
--recovered-generation <last-verified-generation> --previous-http3 OTHER`
(use `H3` instead of `OTHER` only if earlier observed). The generation must
match the most recent verified portal startup in this boot's journal. This
attests the earlier operator observations and retains the actual HTTP/3
result, rather than rerunning network acceptance. Both sessions must now
be idle with their TUN namespaces, session/BPF resources and the exact
LibreWolf private portal directory removed. The bounded wait never stops
or kills a unit. If cleanup is still incomplete, the script prints the
remaining unit states, namespace process names without arguments, and
controller cleanup notices; it does not start storage or component changes.
The final evidence marks the networking as resumed and cleanup as separately
verified after resume; it does not erase the earlier timeout.

For a fresh qualification, the two named LibreWolf profiles must not already exist. Choose alternative
unused names if retrying. The script builds a deterministic candidate archive
from the clean Git HEAD, reports its commit and SHA-256, verifies the installer
upgrade and optional LibreWolf installation, checks preserved profile/catalogue
configuration bytes and the authorized sing-box pair, and guides the operator
through:

1. Create a disposable LibreWolf in SOCKS mode with UDP off; verify genuine
   LibreWolf startup, protected HTTPS, expected proxy/DNS and no WebRTC/direct
   IPv6 leak. Firefox remains the default and LibreWolf never falls back.
2. Switch only the new profile to IPv4 TUN + UoT v2 with HTTP/3 opt-in. Start it
   alongside the existing TCP-only Firefox; verify exact browser identities,
   profile-specific HOME, namespaces, BPF hooks, protected DNS, matching
   SOCKS/TUN HTTPS, STUN and explicit UDP rejection in the control. Record
   the actual browser HTTP/3 outcome separately (STUN is not HTTP/3 proof).
3. Stop only the disposable LibreWolf TUN unit; confirm fail-closed in its
   browser and independent Firefox connectivity. Close LibreWolf, verify
   namespace/resource and private portal runtime retirement, plus new
   generation and new guarded portal proof on restart.
4. Close all sessions and the Manager; clone the disposable LibreWolf, archive
   and restore the clone, verify an encrypted temporary backup and restore the
   clone's marker and engine. This intentionally leaves the two new test
   profiles (and the recoverable previous clone copy) for inspection; it does
   not replace or delete any pre-existing profile.
5. Check browser component identities and the signed LibreWolf remote.
   If a different remote commit is available, use Manager to back up, update
   and roll back only LibreWolf, checking that the Firefox commit is unchanged
   and that the actual updated and restored LibreWolf builds launch with a new
   guarded portal generation.
   If no different commit is available, report `not-exercised`: do not force
   a downgrade or invent rollback evidence.

Record the final `EVIDENCE` line and any FAIL/INCONCLUSIVE results. The
operator's browser observations are manual evidence; an automated assertion
does not establish the absence of all possible leakage or validate RFP
against every site. A lack of HTTP/3 or a missing real update/rollback trial
must remain separately visible.

## Release boundaries

- Source/package integrity and regression tests are required before desktop
  qualification. CI, source simulation and packaging are not desktop evidence.
- Keep existing 6.0 acceptance records intact. Stable 6.1 additionally requires
  explicit evidence for optional installation, legacy profiles, concurrent
  browsers, SOCKS/TUN privacy, fail-closed recovery, storage and component
  maintenance. The stable builder checks these additional scenarios.
- A prerelease archive and its evidence do not authorize a stable tag. Stable
  publication needs acceptance identifying the exact stable artifact and
  explicit review of outstanding limitations; this script never creates a
  stable acceptance record, tag, or release.
