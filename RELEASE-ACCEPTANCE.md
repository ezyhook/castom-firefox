# Desktop release acceptance

**Current status: candidate; partial host verification only.** This document
defines the required checks; its existence does not mean they all passed.
The observed results below do not constitute complete desktop acceptance.

## 6.1.1 Ubuntu GNOME observations

On 2026-12-28 the operator reported a successful in-place update using
source revision [`cfce25c`](https://github.com/ezyhook/castom-firefox/commit/cfce25c10e1bb44b3425ccc7bfdbbe147c72bc43).
The installer and read-only installation check reported 6.1.1, retained user
data, and verified the active/enabled controller, seven desktop profile
entries and four private icon files. The controller source authorization
and active/previous sing-box digests were unchanged. The earlier GNOME
generic gear icon was resolved with the Flatpak-qualified desktop
identities; the operator confirmed the corrected icons. Journal entries
reported the expected Firefox and LibreWolf window app IDs.

The same Firefox UoT profile had TUN mode, IPv4, UoT v2, the HTTP/3 opt-in
and managed preferences enabled, a verified startup UDP proof and active
network/browser units. The diagnostic confirmed protected DNS and matching
SOCKS/TUN HTTPS, a fresh STUN control, and two independent DoH3 lookups;
the TCP-only control had no confirmed DoH3 response and retained HTTPS.
Both namespaces and BPF hooks remained intact. The browser initially
reported HTTP/2, but the operator subsequently observed actual HTTP/3
with the same expected proxy IPv4 in a private Firefox window. This
confirms HTTP/3 capability, not a guarantee of HTTP/3 on every request.
The cause of the earlier HTTP/2 observation was not independently established.

[Source and artifact CI](https://github.com/ezyhook/castom-firefox/actions/runs/52294585822)
passed at the tested revision. The prior 6.1 RC2 desktop evidence remains
applicable to unchanged paths; no repeated host fault matrix is required
merely for new artwork. These are source-upgrade observations, not a new
fresh installation from the exact final archive. The real LibreWolf
component update/rollback was previously unavailable and remains unverified.
The complete exact-archive stable attestation has not been supplied.
Do not infer missing scenario results, remove the stable gate, or claim
independently validated Arch/Hyprland support.

## Observed host verification — 2026-12-12

The maintainer supplied terminal output from an existing Ubuntu/GNOME
installation updated using the Git checkout at
`2fc2383a19fb5d1c2fd1cc1f5947d116f56c26f3`. The reported commands were
`install.sh --upgrade --project ...` followed by
`install.sh --check --project ...`.

- The controller moved from `rc4-cache-mounts` to `rc4-cache-current` and
  reported `active: true`, `enabled: true`, and `pending: null`.
- The source update completed and reported that user data was retained.
  The application check reported `6.0-rc4 current=True`.
- The protected runtime/controller API, private Firefox store, Manager
  launcher and existing `demo` profile launcher passed their checks.
- The host checks found the required tools, Python/systemd capabilities,
  cgroup v2, bpffs, GTK4/Libsecret, Wayland socket and user session bus.
  Secret Service was available.
- The maintainer subsequently opened Manager and reported that existing
  proxy entries remained selectable. This is the intended upgrade behavior;
  an empty catalogue applies to a new installation.
- In response to the profile-launch check, the maintainer confirmed that
  Firefox opened and worked correctly. This establishes the reported basic
  browser-launch/use path for `demo`; stop/relaunch, desktop-entry launch and
  controlled network-failure checks were not separately reported.
- The follow-up upgrade to `d9cd2fb20e9b665caf238cb8d1d7446fe5ba3450`
  also completed successfully. After Firefox exited, the supplied journal
  showed both socat relay services retaining `failed` with exit status 143;
  Manager displayed **Requires attention** and blocked the next launch.
  This shutdown regression was reproduced against that source revision.
  The first fix restored the idle state, but the follow-up host attempt
  reported that systemd still kept four stopped transient units loaded and
  refused to recreate the DNS unit by its old name. The session-generation
  fix avoids name reuse and retains guards against live orphan units.
- After installing the session-generation fix from
  `b1d4b6d358577e72a7515f4bcc6332f8224f7778`, the maintainer reported
  repeated successful Firefox launches of `demo` and the final Manager status
  **Closed**. This confirms same-profile relaunch after the transient-unit
  collision on this Ubuntu/GNOME host. A launch using the desktop entry was
  not separately reported.
- The maintainer then reported launching Firefox again, pressing
  **Disable Network** while Firefox was open, observing that Firefox lost
  Internet connectivity and Manager displayed **No network**, then closing
  Firefox and observing **Closed**. This confirms the user-requested network
  disconnection and cleanup UX, not an independently observed upstream
  proxy/gateway crash, all-path leak test, or subsequent network recovery.
- The maintainer reported the GUI **Verify backup** operation completed
  successfully on 2026-12-12 for an encrypted `.cfbackup` snapshot created
  at `2026-12-12T09:30:54.178670+00:00` from
  `/mnt/home/main/castom_firefox/rc4`. Its authenticated manifest listed
  204 files, 66.9 MiB before compression, profile `demo`, no archived
  profiles, and wire sections `profiles-v4`, `proxy-catalog`, `settings`
  and `sources`. It recorded private Firefox commit
  `133ee82ab33b2d64eb9454a1b51325687938d759050542b21283a2f079f67d21`.
  Proxy Keyring passwords were excluded as designed. This is a reported
  successful decrypt/manifest-integrity check, **not** a restore, file-content
  round-trip or proof of recovered credentials; the snapshot's archive
  digest and destination were not supplied.
- The maintainer subsequently reported a successful GUI **Extract to a
  separate directory** operation for the same verified snapshot, to
  `/mnt/home/main/castom_firefox/backup-extract-test-20261212`. The output
  again identified its UTC creation time as
  `2026-12-12T09:30:54.178670+00:00`, the original project, 204 files,
  66.9 MiB before compression, profile `demo` and the same four wire
  sections and Firefox commit. Extraction targets a new directory outside
  live managed profiles. The user reported completion, but no independent
  hashes of extracted files or rollback have yet been supplied.
- The maintainer subsequently created a separate disposable profile
  `release-test` with a browser bookmark `CF-BEFORE`, produced and verified
  a profile-only encrypted backup, changed that bookmark to `CF-AFTER`
  and used **Restore profile**. After restoration, the bookmark was again
  `CF-BEFORE`. This is a reported successful live browser-data restore
  using a separate test profile; it does not establish restored Keyring
  credentials.
- The maintainer subsequently ran the CLI `rollback-profile` for
  `release-test` against its preserved `data/backups/restore-*/profiles/`
  snapshot. The first confirmation entered the backup token instead of
  the required profile name, and the guarded shell procedure exited without
  invoking the rollback. With the exact confirmation `release-test`, the
  second attempt returned `ROLLED BACK`, `PREVIOUS PROFILE`, and
  `PASS: rollback-profile`. The maintainer then reported that the Firefox
  bookmark was again `CF-AFTER`. This confirms the reported
  `CF-BEFORE` → `CF-AFTER` profile-data rollback on the host. A copy of
  the alternate state remains in the backup staging directory; no cleanup
  has been requested.
- The maintainer then performed a **profile-scoped fail-closed fault
  injection** against `release-test` on Ubuntu/GNOME. Before injection the
  controller reported the browser, DNS gateway and two relays active, with
  BPF verified. The namespace exposed only `lo` and had no IPv4 or IPv6
  default route. The operator verified the generated transient
  `relay-host` unit and killed its **main** `socat` PID with SIGKILL.
  The unit reported `LoadState=loaded`, `ActiveState=failed`,
  `MainPID=0`, `Result=signal`. The immediate controller status was
  `dns=active`, `relay-host=failed`, `relay-netns=inactive`,
  `browser=active`, `browser_present=true`, `managed=true` with
  namespace PIDs remaining. Firefox visibly reported **The proxy server
  is refusing connections** for a new page, while the Manager correctly
  reported **Requires attention** rather than a verified active network.
  After the browser was closed the Manager showed both profiles **Closed**,
  with zero active profiles. This demonstrates fail-closed behavior for
  the injected host-relay failure and subsequent cleanup; it is not an
  independent all-path leak test, a gateway crash test, or a host-network
  traffic capture.
- Following this injected `relay-host` failure, the maintainer relaunched
  `release-test` and supplied Manager network-check screenshots. The
  protected gateway displayed **6/6 BPF confirmed**; the network check
  reported external IPv4 `93.113.202.5`, IPv6 available, and configured
  Cloudflare DoH reachable. This confirms service recovery and working
  connectivity through the configured test path, not independently captured
  absence of DNS or IPv6 leaks. After closing Firefox, the user supplied
  `PASS: idle` and controller `status` with all four services
  `inactive`, `browser_present=false`, `pids=[]`, and `managed=false`.
  Thus the exercised relay fault → relaunch → check → clean shutdown cycle
  completed on the host.
- The maintainer then injected a **DNS/sing-box gateway main-process
  SIGKILL** into `release-test` while Firefox remained open. Before
  injection, the controller reported the profile's four units active and
  BPF attachments present. The namespace had no IPv4 or IPv6 default
  route. The selected `castom-firefox4-dns-release-test-...` transient
  unit was checked as the trusted `start-gateway.py` service with a
  nonzero main PID. After SIGKILL, the unit reported
  `LoadState=loaded`, `ActiveState=failed`, `MainPID=0`,
  `Result=signal`; controller status showed `dns=failed`,
  `relay-host=inactive`, `relay-netns=inactive`,
  `browser=active`, `browser_present=true`, and 14 namespace
  PIDs. After Firefox was closed, `idle release-test` returned
  `PASS: idle` and `status` showed all four units `inactive`,
  `browser_present=false`, `pids=[]`, `managed=false`.
  This verifies gateway-fault propagation and completed cleanup.
  **The submitted log does not include a Firefox page-load result
  immediately after gateway failure**, so this particular fault's
  browser-level leak check remains unverified.
- Following that SIGKILL test, the maintainer relaunched `release-test`
  and supplied a Manager screenshot of a successful network check:
  **BPF 6/6 confirmed**, external IPv4
  `93.113.202.5`, IPv6 available, and configured Cloudflare
  DoH reachable. This confirms the configured profile's
  connectivity after gateway failure, not an independent DNS leak
  capture. Following browser exit, the user's CLI returned
  `PASS: idle` and `status` with `dns`, `relay-host`,
  `relay-netns` and `browser` all `inactive`,
  `browser_present=false`, `pids=[]`, `managed=false`.
  Gateway SIGKILL → cleanup → subsequent relaunch → verified network
  → clean idle has therefore passed on this Ubuntu/GNOME host.
- The maintainer then supplied three **BrowserLeaks browser-side test
  screenshots** from the configured `release-test` profile. The IP test
  reported public IPv4 `93.113.202.5` and IPv6
  `2a10:9007:3:b::15`, matching the application's previous IP-mode
  probe. The DNS leak test reported four resolvers, all identified as
  Cloudflare in Miami, USA: `108.162.213.219`,
  `108.162.213.225`, `2400:cb00:17:1024::6ca2:d5db` and
  `2400:cb00:17:1024::6ca2:d5e1`. No unrelated DNS provider
  appeared. The WebRTC test reported `No Leak`, no local or public
  WebRTC IP, with `RTCPeerConnection=False` and
  `RTCDataChannel=False`; this reflects the application setting
  `media.peerconnection.enabled=false`, not an active WebRTC relay
  bypass trial. This is a **passed browser-side observation** for the
  configured proxy/DoH path, but it does not independently correlate
  those addresses to the host's direct network identity or demonstrate
  absence of packets bypassing the proxy. Scoped NetNS observation and
  host-route comparison remain pending.
- The maintainer subsequently captured a **60-second read-only tcpdump
  summary on `lo` inside `castom-firefox4-release-test`** while
  rerunning the BrowserLeaks DNS test. The supplied terminal output was
  `Captured packets: 2723`, `SOCKS 1080 packets: 2722`, and
  `DNS 53/853 packets: 0`. These numbers count tcpdump text lines
  matching a port regex (not independently parsed packet records);
  one line was not classified as SOCKS. In the sampled test interval
  the tool observed loopback SOCKS traffic and no classic DNS
  packets on ports 53/853 in that profile network namespace. The
  test does not establish that the host-side sing-box process made
  no other network connections, and it does not inspect encrypted
  DNS upstream content. Host-side gateway socket attribution and
  external-route capture remain pending.
- The maintainer then observed `release-test` gateway sockets for
  approximately 30 seconds using read-only `ss -tunap` samples,
  filtered by the main PID of its generated transient DNS/sing-box
  service (`551949` in the supplied test). The output showed the
  gateway's loopback listener on `127.0.0.1:1104`, accepted
  loopback TCP connections, and outbound TCP connections only to
  `127.0.0.1:1096`, the configured Wireproxy US SOCKS5 upstream.
  `ESTAB`, `CLOSE-WAIT` and `FIN-WAIT-2` states occurred.
  No non-loopback IPv4/IPv6 address or UDP socket owned by this
  gateway PID appeared in the submitted samples. This is a
  **passed sampled socket-attribution check**, not a continuous
  packet capture or a statement about Wireproxy's own external
  connections. Unexpected short-lived traffic or sustained socket
  accumulation cannot be excluded from this observation.
- For the **reported post-reboot check**, the maintainer supplied terminal
  output showing `castom-firefoxd.service` `active` and `enabled`,
  application `6.0-rc4`, and a successful controller `ping`
  with `storage_layout=2`, `updates=runtime`, and the correct project
  path `/mnt/home/main/castom_firefox/rc4`. Both `demo` and
  `release-test` returned `PASS: idle` and complete controller status
  showing `dns`, `relay-host`, `relay-netns`, and `browser` all
  `inactive`, `browser_present=false`, `pids=[]`, and
  `managed=false`. This passes controller startup and idle-state
  recovery as reported after reboot; the supplied terminal output does
  not itself record a new boot ID. In the follow-up, after instructions
  to launch Manager via its GNOME shortcut, browse using `release-test`,
  verify the active state and BPF 6/6, and close Firefox, the
  maintainer confirmed that everything worked correctly after reboot.
  This completes the maintainer-reported `reboot-recovery` desktop
  launch/stop smoke test on this existing Ubuntu/GNOME installation,
  without separate terminal or screenshot evidence for the final GUI
  interaction. It does not validate a fresh installation or an exact
  future release archive.
- In the subsequent **read-only component inventory**, the installed
  `6.0-rc4` instance reported protected controller API `5.5`,
  `storage_layout=2`, `updates=runtime`, active sing-box SHA-256
  `82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f`
  (version `1.14.9`) and authorized previous SHA-256
  `f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c`
  (version `1.14.8`). The private Firefox was `162.0` on commit
  `133ee82ab33b2d64eb9454a1b51325687938d759050542b21283a2f079f67d21`
  with `org.freedesktop.Platform/x86_64/25.08`. The online check
  reported the same Firefox remote commit and sing-box `1.14.9` as
  the latest stable, so neither had a newer update available at that
  moment. The runtime's remote commit was **not separately checked**.
  This is **inventory evidence only**, not successful update or rollback
  execution; a reversible sing-box component transaction remains
  pending, and both profiles must be idle before attempting it.
- Before the planned reversible sing-box rollback, the maintainer ran a
  **read-only authorized-binary integrity preflight** against the
  existing `rc4` installation. Both `demo` and `release-test`
  returned `PASS: idle`. The user-owned
  `data/bin/82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f`
  and `data/bin/f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c`
  were verified as owner-protected regular files whose independently
  calculated SHA-256 matched the controller's active and previous
  authorizations. The system service reported `active`. This passes
  **rollback preflight only**; neither privileged authorization nor
  binary selection was changed, and runtime rollback/restore remains
  unverified.
- Following the preflight, the maintainer supplied the **post-rollback
  controller and component status** from the installed RC4 application.
  The controller's active SHA-256 became
  `f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c`
  (sing-box `1.14.8`), its previous SHA-256 became
  `82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f`
  (sing-box `1.14.9`), and `castom-firefoxd.service`
  reported `active`. This passes **live authorization switch and
  controller restart** after the rollback. Functional browsing and BPF
  validation under `1.14.8`, followed by switching back to
  `1.14.9`, remain pending; do not mark the entire
  `update-rollback` scenario passed yet.
- In a later screenshot from the GTK Manager, the operation log said
  `PASS: previous sing-box restored`, but the visible component fields
  still showed installed `1.14.9`, reserve `1.14.8`.
  The accompanying **post-close CLI evidence** independently reported
  `release-test` and `demo` both `PASS: idle`, active SHA-256
  `f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c`
  (`1.14.8`), previous SHA-256
  `82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f`
  (`1.14.9`), and the controller service `active`.
  This suggests potentially stale GTK component details after the
  successful transaction; a fresh UI status check and the sequence
  of screenshot capture versus transaction completion have not yet
  been established. Do not treat the screenshot as proof of the
  selected runtime version or of browser-level IPv4/IPv6, DNS, or BPF
  checks under `1.14.8`.
- The maintainer subsequently **reported a successful return to sing-box
  `1.14.9`** via the rollback mechanism. No post-return `ping`
  digest output, Manager refresh screenshot or independent
  `release-test` browser/BPF/DNS result accompanied that report.
  Record this as **operator-reported reversible switch**, not yet as
  a fully evidenced end-to-end `update-rollback` acceptance.
- Follow-up **read-only installed-state verification** supplied the exact
  controller SHA-256 pair after returning to sing-box `1.14.9`:
  active `82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f`;
  previous `f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c`.
  Both profiles were `PASS: idle`. This confirms the authorized
  selection returned to the original pair.
- The next read-only installer integrity check **did not complete**:
  it was run from a separate local `github` checkout at commit
  `5c7b3c4`, whose `installer.py` accepts only RC2/RC3 application
  `VERSION` files. Its output ended with
  `ERROR: Expected RC2 or RC3 VERSION` when inspecting installed
  `6.0-rc4`. Prerequisite capability checks passed, but subsequent
  profile config hashes and controller-state checks in that shell
  block never executed due to `set -e`. This is an **older
  maintenance-source mismatch**, not evidence of installed RC4
  corruption; re-run `--check` from the exact RC4 release source
  before any deactivate/reactivate transaction.
- An offline source inventory then found **60 installed RC4 files**;
  relative to the newer published payload there were no missing or extra
  files and exactly one changed module, `app/updates/updates.py`.
  The installed file SHA-256
  `4429185dd11e904fceecb0abc58c7fc201550af608f53274f60ea3d05d333bb7`
  matched the previously published application revision. The release
  manifest was corrected to retain that complete previous payload
  inventory (commit `cd68c25`, with a regression test).
- Using the corrected installer source `cd68c25` in a separate
  `release-maintenance` worktree, the maintainer subsequently
  reported **`PASS: read-only RC4 installation check`** and
  **`PASS: RC4 maintenance preflight completed`** on the existing
  Ubuntu desktop. The inspector recognized `6.0-rc4 current=False`,
  successfully checked the `rc4-cache-current` root authorization
  (`active=True`, `enabled=True`), private Firefox/runtime store
  and Manager plus two profile launchers/icons. Systemd reported
  `active` and `enabled`. Captured profile configuration SHA-256:
  `demo`: `ba0a0b01797e69667ed378b27d595aa3597243b6877106bcb2f346aeb2f14396`;
  `release-test`: `ee1257336480f1dacd393f7ea78d3fa9fae45580803afba7e99c80d715149f64`.
  This passes the **maintenance preflight**.
- The maintainer then supplied the **full live deactivate/reactivate
  terminal transcript** from the installed RC4 application, using
  source `cd68c25`. Both profiles and Manager were verified idle
  before the operation. `--deactivate` reported
  `active=false`, `enabled=false`, `pending=null`;
  three project-owned desktop launchers were absent, the private
  Flatpak tree was retained, and `--check` accepted the intentionally
  disabled controller. `--reactivate` reported
  `active=true`, `enabled=true`, `pending=null`;
  Manager and both profile launchers/icons were restored. The final
  `--check` passed protected controller authorization,
  independent Firefox/Flatpak and desktop integrity. Active
  sing-box SHA-256 remained
  `82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f`
  and previous remained
  `f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c`.
  Both previously captured **profile configuration checksums matched
  before and after the lifecycle**, and both profiles again reported
  `PASS: idle`. The command ended with
  `PASS: deactivate/reactivate lifecycle completed`.
  This **passes the controller/launchers/config-retention part** of
  `deactivate-reactivate` on this installation. A user-observed
  post-reactivation desktop launch and browser connectivity/BPF
  smoke check are still needed; unchanged profile configuration hashes
  alone do not prove every byte of browser data is unchanged.
  This run was against the installed recognized previous RC4 source
  revision, not an accepted final release archive.
- Follow-up **post-reactivation CLI verification** returned
  `PASS: idle` for `release-test` and `demo` and
  `PASS: post-reactivation cleanup and service state`, confirming
  `castom-firefoxd.service` active/enabled at the time checked.
  No separate Manager launch, loaded HTTPS page, proxy route or
  BPF 6/6 observation was provided with this follow-up.
  The desktop/browser smoke portion of the scenario remains pending.
- The maintainer then performed the **actual journaled RC4 application
  upgrade** from the recognized earlier payload to the current
  `cd68c25` payload, without changing active/previous sing-box
  authorizations. The terminal transcript shows a user-owned backup
  created beneath `data/state/install/application-updates/`,
  a protected-controller `prepared` state with the service stopped,
  a successful root reactivation with `pending=null`, restored
  Manager and both profile desktop entries/icons, and
  `PASS: application update completed; user data retained`.
  Post-upgrade `install.sh --check` reported
  `APPLICATION: 6.0-rc4 current=True`,
  `CONTROLLER: rc4-cache-current active=True enabled=True`,
  and passed systemd/controller, independent Flatpak and desktop
  checks. The `app/updates/updates.py` SHA-256 matched the new
  pinned `19ac80e16749f0886a417bb2f78c45a69f386729712424f298c603f6da1f1038`;
  both previously recorded profile configuration SHA-256 hashes
  remained unchanged. The controller returned the original
  sing-box authorization pair (active `82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f`,
  previous `f2cee371635fc99156d6c86258d9edad03caa36091f62c96eef9817aa7aad48c`).
  The full command ended with `PASS: RC4 application upgrade completed`.
  This **passes the live application source upgrade and the immediate
  controller/launcher/config-retention checks** on this host. It does
  not establish a deliberate crash-and-recover live trial, a
  browser-level smoke check after the upgrade, or end-to-end Firefox
  update/rollback acceptance; neither is this a clean-install or
  exact-archive acceptance.
- Follow-up **live post-upgrade `release-test` session inspection**
  returned `PASS: managed Firefox session`,
  `PASS: all four services active` (`dns`, `relay-host`,
  `relay-netns`, `browser`), and
  `PASS: six expected BPF network hooks`. The client checked the
  controller's structured status while Firefox was present and
  verified the six expected network attachment pairs, permitting
  one additional `sd_devices` device filter. This confirms
  controller-managed active-session services and attachment inventory
  after the live source upgrade. It **does not independently verify**
  website loading, DNS/request routing or absence of brief leaks.
  The subsequent post-browser `idle` and active/enabled service
  verification command was provided without execution output,
  so the post-upgrade cleanup was pending until the next report.
- The maintainer subsequently supplied the **post-browser cleanup**
  terminal output: `release-test` and `demo` both returned
  `PASS: idle`; `castom-firefoxd.service` was verified
  `active` and `enabled`; and the shell block printed
  `PASS: post-upgrade browser cleanup`. Together with the preceding
  active-session status, this **passes the post-upgrade managed
  Firefox start/services/BPF/stop lifecycle checks** on the Ubuntu
  host. It still does not establish continuous DNS/network capture,
  independent leak exclusion, HTTPS browsing content confirmation,
  or acceptance of a freshly installed final archive.

This verifies the reported upgrade/check path on one existing installation,
and reports the later same-profile relaunch, manual network disconnect,
isolated host-relay and gateway SIGKILL fault injections with
successful recovery and cleanup, and profile backup/restore/rollback
behavior on the session-generation revision identified above. Exact kernel
and package versions were not included in the supplied logs. A fresh
installation, gateway-fault browser-level connection/leak checks,
continuous external-path attribution and DNS leak checks, upstream
proxy failure, Firefox component update/rollback, interrupted-update
recovery on the real host, and other remaining scenarios below are
still unverified for this candidate. The bidirectional sing-box
version switch was separately observed; that evidence must not be
conflated with untested Firefox update/rollback behavior. Earlier terminal evidence refers to
earlier commits; the later functional observations include operator reports,
CLI rollback output, fault-injection terminal output and screenshots.
These reports do not establish acceptance of an exact installation archive
or later source changes.

## Three separate results

| Result | Evidence | What it establishes |
| --- | --- | --- |
| Source ready | CI suites and `release_path_review.py` | Code/manifest/pin consistency and tested behavior |
| Verified artifact | Archive SHA-256 and builder receipt | Deterministic selected source, valid extraction and payload preparation |
| Desktop accepted | Operator report for that archive on each declared supported target | Actual installation, browser isolation and maintenance on supported desktops |

The source workflow uses an Ubuntu runner for offline tests. That is not an
Ubuntu/GNOME desktop acceptance run. Root simulations use temporary files and
fake service/BPF responses; they are not host integration evidence.

## Test environments

Use a disposable system or a machine with a verified backup. Record distro,
kernel, systemd, Flatpak, desktop/compositor, Wayland session and Secret Service.
Ubuntu/GNOME/Wayland is required for the first release. Arch/Hyprland is
experimental and optional until explicitly declared supported. Test it
separately before making that declaration. Keep the existing ordinary
Firefox installation and unrelated Flatpak stores as comparison points.
Use test credentials rather than publishing live proxy secrets in evidence.

## Required scenarios

| Record key | Acceptance scenario and observable result |
| --- | --- |
| `fresh-install` | Extract the archive and install into a new chosen directory. Missing packages follow the documented installer flow. Manager starts; existing ordinary Firefox/store remains intact. |
| `authenticated-proxy` | Save and use an authenticated proxy through Secret Service. Wrong credentials fail with an understandable error and no direct-connection fallback. |
| `independent-profiles` | Create two profiles with different settings, modify browser data in one, and verify isolation plus one shared private Firefox/runtime store. |
| `browser-start-stop` | Launch from manager and desktop entry, browse through the selected proxy, stop, relaunch, and confirm correct status and cleanup. |
| `dns-ip-modes` | Exercise documented DNS selections and IPv4/IPv6 modes with a proxy that supports the relevant protocol. Verify external IP and intended DNS route. |
| `fail-closed` | Interrupt proxy/gateway operation while browsing. Verify traffic is blocked rather than escaping over the host connection; restore the service and relaunch. |
| `backup-restore-transfer` | Backup/export a test profile, restore/import it, confirm browser data and settings, then delete/recover only the intended test data. |
| `update-rollback` | Update the application/Firefox/sing-box using documented commands/UI, check the selected versions, and exercise available rollback and an interrupted/failed update. |
| `reboot-recovery` | Reboot or interrupt at the documented recovery points, then verify the controller reconstructs a consistent runtime and profiles still launch. |
| `deactivate-reactivate` | Deactivate/reactivate, check launcher behavior and service state, and confirm that all retained user data remains available. |
| `audio-permissions` | Default off; opt in while idle, observe the recording-access warning, play audio, remove permission and relaunch. Check missing audio socket fails closed, clone/import does not inherit permission, and network isolation remains intact. Do not claim playback-only isolation or microphone/camera support. |
| `network-defaults` | A new profile defaults to SOCKS, UDP off, HTTP/3 off and WebRTC disabled. Verify idle-only opt-ins, unsupported combinations refused, proxy-change/clone/import reset rules and restore of the same profile. No global firewall, route, DNS or Flatpak override changes. |
| `managed-tun` | Exercise both IP policies with protected DoH, matching SOCKS/TUN HTTPS and separate network worker/gateway identities, exact namespace interfaces/routes and BPF. Verify the browser exit matches current protected HTTPS and Manager's fresh network check, including the intended upstream outbound. Test TUN, DNS and each relay loss; fresh browser requests during outage must fail, the independent profile remains online, all old services retire and protected network returns on relaunch. |
| `uot-v2-isolation` | Run an opted-in IPv4 UoT v2 profile beside a TCP-only control. Require two STUN replies matching fresh protected HTTPS, explicit UDP rejection in the control while HTTPS works, incompatible upstream refusal with cleanup and no direct/native UDP or silent downgrade. Verify both profiles' DNS and network identity. |
| `udp-destination-policy` | Validate the installed default and active candidate enforcement of local/private, special-purpose, multicast and IPv6 UDP restrictions, prohibited external DNS/DoT/mDNS/LLMNR, and the link-local UDP guard. Verify explicit denials using controlled destinations and positive public IPv4 UoT controls; ensure the TCP route is unchanged. |
| `http3-fallback-recovery` | Opt in separately on the UoT profile. Observe real Firefox HTTP/3 and TCP-only control HTTP/2. With only UDP/443 selectively denied in the target namespace, observe fresh HTTP/2 with unchanged IPv4, retain protected DNS/HTTPS, STUN and control availability, remove only the test rule, confirm original routes and HTTP/3 recovery. Verify fail-closed and H3 relaunch; WebRTC stays disabled. |
| `uot-component-update` | Download and stage a verified compatible sing-box candidate, trial protected SOCKS and TUN plus real UoT delivery, consume the bound proof on Polkit activation, exercise retained-binary rollback and verify paired managed profiles on both authorized versions. Confirm failed/incompatible trials never change the active authorization or leave test resources. |

For the development branch's new features, use the matching source checkout's
reviewed helpers under [experiments/udp](https://github.com/ezyhook/castom-firefox/tree/develop/tun-network/experiments/udp) where
appropriate, against the installed exact candidate archive. The helpers are
not shipped in the installation archive. Verify installed source and binary
identity before a privileged test; use disposable profiles and controlled
destinations, and compare host state before and after. No production upstream
configuration or personal address is required in public evidence.
Actual external IPv6 forwarding, native UDP ASSOCIATE, WebRTC and media
capture remain deferred and are not required to pass as enabled features;
do not declare them supported. IPv4/dual policy and rejection of disallowed
IPv6 paths must still be verified.

A failed or unavailable scenario stays unverified. If a target is not tested,
do not describe its support as validated. Rerun scenarios affected by changes,
plus the short fresh-install/start/stop smoke path, on the rebuilt archive.

## Attestation record

`build_release.py --stable` requires a JSON object with:

- `schema`: `1`.
- `artifact_sha256`: the exact tested archive digest.
- `version`: the archive's `payload/VERSION` value, without a prerelease suffix.
- `tested_commit`: the 40-character Git commit used to build the tested artifact.
- `supported_platforms`: initially `["ubuntu-gnome"]`. Add `arch-hyprland` only
  after its complete acceptance. Ubuntu/GNOME must always be included.
- `systems`: an entry for each declared supported platform. Each entry contains
  nonempty `tester`, `tested_at`, `environment`, `evidence` strings and a
  `scenarios` object with every key above set to `passed` only after observation.

Keep the original logs and name their location in `evidence`. The validator
checks the declaration and identity; it cannot independently witness a desktop
session. Do not fabricate an attestation from unit-test output.

The acceptance JSON is not part of the archive. Archive timestamps and owner
metadata are normalized, and its content comes only from the packaging
allowlist. Therefore committing an acceptance report or changing tests without
changing shipped files does not change the tested archive bytes. The exact
archive hash is authoritative; `tested_commit` preserves the original context.

For stable tag CI, commit the completed report as `release-acceptance.json`.
It is deliberately excluded from the installation archive. A report for a
different archive or with any unverified scenario is rejected. The workflow
uploads files for review and does not publish a release automatically.
