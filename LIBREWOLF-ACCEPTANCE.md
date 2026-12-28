# 6.1 series desktop acceptance

RC2 passed the Ubuntu/GNOME/Wayland desktop smoke qualification. The original
operator receipt identifies commit `ca733eb0441dccc3d1a90f64796407d50be1d552`
and archive SHA-256
`6544f7ac18229ad7db93ad0ed723eff0090a8d8c2a9167031e5cc7f383798f93`.
The original receipt did not confirm HTTP/3; the operator subsequently
confirmed an actual LibreWolf HTTP/3 connection. The post-merge CI archive
was byte-identical to that RC2 archive.

The managed private portal and guarded Glycin decoders, shared controller
with separate browser sessions, SOCKS and TUN privacy, UDP isolation,
fail-closed recovery, generation cleanup, clone, archive/restore and
encrypted backup/restore were confirmed. A real LibreWolf component
update/rollback was not exercised because no different signed remote
commit was available. This is not a complete stable attestation for the
final 6.1 archive. See the [RC2 evidence record at its preserved source
revision](https://github.com/ezyhook/castom-firefox/blob/7f2729d8de43e92247f21c980dcee3b612f22cf7/experiments/release/records/6.1-rc2-ubuntu-gnome.md).

Retain the existing network and desktop evidence; do not repeat the old
fault matrix merely because the final version number changed. Qualify affected
paths and the final archive smoke path under the
[release acceptance policy](RELEASE-ACCEPTANCE.md). Keep unavailable
scenarios unverified. The published 6.0 tags are not modified.

## Additional engine-specific scenarios for 6.1

| Record key | Acceptance scenario and observable result |
| --- | --- |
| `optional-private-librewolf` | Install the signed optional LibreWolf app only in the private store; verify the exact deployment and guarded offline Glycin decoder portal. |
| `legacy-firefox-preserved` | Update a recognized installation while retaining existing Firefox profiles, configuration, private browser component and sing-box authorization pair. |
| `concurrent-browser-engines` | Launch both engines and verify independent generations, selected executable identities, namespaces and managed network services. |
| `librewolf-socks-tun-privacy` | Confirm protected HTTPS and DNS in each LibreWolf network mode, expected proxy IP, no observed direct IPv6/WebRTC leak and UoT isolation versus a TCP-only control. |
| `librewolf-fail-closed-recovery` | Stop only the disposable LibreWolf TUN unit; verify denial of external paths, independent Firefox connectivity, cleanup and successful recovery. |
| `librewolf-storage` | Preserve immutable engine identity through clone, archive/restore and encrypted backup/restore without changing the original profiles. |
| `librewolf-component-update` | Exercise an actual signed LibreWolf remote commit change and rollback, verify both browser identities and shared runtime integrity. If no different remote commit is available, retain the scenario as unverified. |

Preserve prior
evidence for unchanged paths, and identify the final archive in the
attestation. Source-level simulations and the absence of an upstream update
are not evidence of an actual component transition.

## Preconditions

- Ubuntu/GNOME/Wayland, x86_64; normal desktop user; active sudo and Polkit.
- A clean checkout of the exact reviewed candidate commit on
  release branch, separate from the deployed installation.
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

If the exact reviewed 6.1.1 payload is already installed and the existing disposable LibreWolf SOCKS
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
