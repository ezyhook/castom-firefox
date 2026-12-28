# Transparent network development

The `develop/tun-network` branch starts from the published `v6.0-rc4` tag
(`8ffd513a1ec5800d849d83fea51b7d380fa15d5b`). Keep that release unchanged.
Do not declare a new stable release before desktop acceptance. The reference
design is Castom Apps 0.2.0: an isolated loopback + TUN namespace and a
fixed-endpoint host relay. Its current UDP policy rejects non-DNS UDP.

## Tracking and current status

**Tracking issue:** [#3 — Development roadmap and release acceptance](https://github.com/ezyhook/castom-firefox/issues/3).

**Last evidence review:** 2026-12-26. This is the versioned development plan;
the issue is the visible progress checklist. Read both before continuing work.
Keep completed evidence with the exact revision and test platform. Mark only the
specific acceptance gate that was exercised; a source test, live desktop test
and exact-artifact acceptance are different results. Record failed or unavailable
checks, scope decisions and the next step. Update the issue and this file after
each implementation milestone or maintainer acceptance report. Keep the issue
open until all required gates pass or the maintainer explicitly revises scope.

| Stage | Status on 2026-12-26 | Remaining acceptance |
| --- | --- | --- |
| RC4 baseline | Published candidate; preserved | Do not modify the published RC4 tag |
| 1 — Audio | Implemented; Ubuntu playback verified | Disabled/enabled/removal, absent service, isolation regression and other desktop acceptance |
| 2A–C — Disposable TCP TUN | Ubuntu prototype accepted | No general UDP or IPv6 forwarding claim |
| 2D.1–4 — Contract and trusted worker | Implemented and prototype/source tested | Full managed lifecycle and release acceptance |
| 2D.5–9 — Managed TCP TUN | Ubuntu launch, readiness retry, TUN loss, cleanup, relaunch and concurrent native-tail lab accepted | Other fault paths, both IP policies, update/rollback, reboot |
| 3 — Relay evaluation | UoT v2 selected for first disposable proof | Confirm interop; evaluate native UDP ASSOCIATE separately |
| 4 — Optional UDP | Stages 4A–4B.2b live accepted; Stage 4C managed IPv4 transport, all four individual network unit stops, cleanup after host-relay loss, post-relaunch delivery with explicit UDP-off rejection and incompatible upstream refusal verified on Ubuntu. Installed defaults and isolated candidate guard verified (12/12 TUN, 15/15 gateway). Ubuntu controller upgrade, scoped guard and periodic audits passed. Firefox loaded BrowserLeaks with Cloudflare-only DNS on both profiles. UoT trial, Polkit activation of retained 1.14.8 and rollback to 1.14.9 passed with managed transport accepted on both versions | Fresh browser IPv4 comparison and intended upstream route. A new component download and external IPv6 remain separate |
| 5 — QUIC and WebRTC | Paired live DoH3 succeeded in UoT and had no confirmed answer in TCP-only TUN; earlier HTTP/3 trace unconfirmed. Explicit experimental Firefox H3 installed and actual browser H3 confirmed; TCP-only H2, UoT H2, BrowserLeaks sample, paired live isolation and controlled HTTP/2 fallback with unchanged browser IPv4 and managed fail-closed/relaunch transport, old-generation retirement and fresh browser H3 after relaunch passed; WebRTC disabled | Exact-artifact acceptance, including browser outage and control H2; separate WebRTC and media-capture review |
| 6 — Release acceptance | In progress: source/CI blocker corrected; 17 feature-specific acceptance gates; first complete CI and verified archive passed | Final documentation CI, production security review, select exact artifact and complete Ubuntu acceptance; separate Arch acceptance |

**Immediate next action** — Stage 6 source and artifact qualification.

Ubuntu development H3, controlled fallback to H2, managed TUN failure,
paired transport recovery, old-generation retirement and fresh browser H3
after manual relaunch are confirmed. The new browser trace reports HTTP/3
with the same IPv4 as the earlier trace. A fresh control H2 trace on this
particular relaunch and browser request during the full TUN outage are not
shown; retain those specific observations for exact-artifact acceptance.
Keep WebRTC disabled and the default SOCKS/TCP-only policy unchanged.

The first Stage 6 review inspected the branch against published RC4;
the tree is 70 commits ahead at the review baseline `a9639fe`.
The GitHub Actions run at that baseline failed the current source
and root simulation jobs because `test_runtime_update.py` exceeded
CPython's static block limit in its multi-mock fixture. The artifact job
was skipped. Refactor the fixture with ExitStack and preserve the original
assertions. Require the expanded documented feature-specific acceptance
keys in the stable builder. The corrected source at `332d8b0` passed current and legacy
CI, all seven root simulations and artifact verification. Its CI
archive digest matched the local repeat builds. Review the remaining
production security boundary and packaging, verify CI on any subsequent
documentation revision, select a reproducible candidate, then accept
the exact selected artifact on the target desktop. A new component download, intended upstream route and
fresh Manager/browser IP comparison are separate gates. Do not republish
or move the RC4 tag, and do not claim readiness based on development tests.

## Stage 1 — Audio (independent of TUN)

- Explicit per-profile opt-in with a visible recording-access warning.
- Verify the local audio socket before launch and the sandbox socket afterward.
- Do not change proxy, network, DNS or D-Bus policy. Do not use global overrides.
- Test disabled and enabled profiles, permission removal while idle, actual
  playback and the existing isolation acceptance scenarios on both desktops.
- Test audio service absence and stopped-proxy behavior. The audio service
  must be trusted. A playback-only broker is a separate future feature.

## Stage 2 — TCP-only transparent TUN prototype

The first development-only experiment is in [experiments/tun](experiments/tun/README.md).
It reuses the active host gateway and adds a disposable TUN worker without
modifying the installed application payload. Live desktop results and an
architecture review are required before integrating the controller or Firefox.

Ubuntu acceptance of the initial disposable TCP-only experiment succeeded
on 2026-12-16 at commit `031cc6675c650476ab91500afefae81c416f4aff`.
The supplied live log reports exact interfaces/routes, protected DoH, both
numeric HTTPS paths with identical exit IPs, TCP rejection after TUN loss,
unchanged original session, and cleanup. The earlier failed starts exposed
an asynchronous default-interface monitor reset.
Stage 2B replaces the temporary journal readiness barrier with bounded
data-plane checks and exercises loss and restoration of the disposable relay.
Ubuntu Stage 2B acceptance succeeded on 2026-12-16 at commit
`259c0ef1947f6c44f01d30b79c618d1cb2504219`: readiness succeeded on retry,
numeric HTTPS matched SOCKS, stopping the disposable relay rejected a new
HTTPS request, restoration recovered the same exit IP, and IPv4/IPv6 TCP
and UDP were rejected without TUN. Original session and cleanup passed.

Stage 2C launches the installed private Flatpak Firefox in the disposable
TUN namespace with an independent temporary HOME, SOCKS disabled, and
Firefox TRR-only using the selected resolver and pinned bootstrap address.
The TUN TCP/DoH policy and host BPF remain unchanged.
Ubuntu Stage 2C browser acceptance succeeded on 2026-12-16 at commit
`863ec75581559928567f6d0c52ec536a81b61ea8`: 17 policy tests passed, active
DNS/HTTPS readiness and numeric SOCKS/TUN exit-IP comparison passed, the
actual unprivileged Firefox process was confirmed in the isolated TUN
namespace, the browser displayed a DNS leak-test page reporting Cloudflare
as the sole observed DNS provider, and the original managed session remained
active. The transient browser timed out as designed and the namespace and
temporary HOME were removed; IPv4/IPv6 TCP/UDP rejection without TUN passed.
The screenshot is not an exhaustive leak audit and does not establish IPv6
forwarding or ordinary UDP support. Native resolver integration for other
applications, controller integration, external UDP delivery and Arch acceptance
remain separate gates.

Keep the existing SOCKS mode as the default until acceptance. Prototype a
controller-managed per-profile `lo + tun0` namespace, with no veth, physical
interface, NAT, forwarding, or route into the host namespace. No host routing
tables, firewall or DNS configuration should change. Use the already managed
sing-box binary, not a second independently updated installation.

A trusted supervisor creates the namespace and tunnel with narrowly scoped
network administration privileges. Unprivileged Firefox must not receive the
TUN device, gateway credentials or network administration capabilities.
Determine whether the pinned sing-box build can use a pre-created tunnel or
whether a separate confined TUN worker needs namespace-local CAP_NET_ADMIN.
Never grant it to a host-network process. Keep the existing host egress BPF
restrictions: only the configured upstream endpoint is permitted. Consider a
separate relay using SCM_RIGHTS to transfer an isolated listener; do not make a
general-purpose host socket or arbitrary destination relay available to Firefox.

Use explicit IPv4/IPv6 routes via tun0 and a controlled private DNS endpoint.
Redirect DNS to the chosen authenticated DoH via the upstream, fail closed on
resolver failure, and do not silently use the host's resolv.conf or DNS.
Set native Firefox network configuration only in transparent mode. Keep
non-DNS UDP, QUIC and WebRTC disabled. Verify compatible MTU, DNS interception,
IPv4-only and dual policies, and readiness before Firefox starts.
Prototype on a disposable namespace before integrating controller lifecycle,
RPC, status, per-profile settings, backup/transfer, and update rollback.

## Stage 2D — Controller-managed TUN mode (experimental acceptance)

Use the successful Stage 2C as the baseline, not its temporary unit names,
same-UID worker, or lifetime limits. Keep release RC4 and default behavior
unchanged. Implement in the following order:

1. **Profile and RPC contract.** Introduce a validated optional
   `network_mode` field accepting only `socks` and `tun`. Absent means
   `socks`; `ip_mode` (IPv4/dual), DNS, locale, timezone and audio remain
   independent. Preserve the chosen mode through ordinary edits and
   validated backup/restore. Change mode only while idle. The root RPC
   accepts data, not commands, capabilities, paths, or arbitrary
   sing-box configuration. Explicitly version the capability so an older
   controller cannot silently treat an opt-in TUN request as SOCKS.
   The initial candidate contract passed all 11 pure tests, 17 TUN
   regression tests and source review on Ubuntu at commit
   `475ca7019fc2066821da326742151d506c8a7ea6`. The next candidate moves the
   contract into [payload/app/core/network_mode.py](payload/app/core/network_mode.py)
   and wires layout-2 profile creation, validated idle edits, inspection,
   managed Firefox preferences, and the client launch gate. Legacy absent
   mode preserves byte-identical SOCKS preferences. Switching back from
   TUN retains explicit SOCKS in order to reset old Firefox TRR settings.
   At that milestone the controller did not advertise the capability; both
   the client and the then loopback-only launcher rejected TUN. The source-stage tests
   in [test_profile_network_mode.py](tests/network/test_profile_network_mode.py) cover
   persisted mode, legacy launch rejection and encrypted restore/rollback.
   Ubuntu acceptance at `9af796e55b63263e82dac242dabe288712ed3c48`
   passed all 41 profile/contract/TUN/audio/storage tests and the source
   integrity review. No installation or controller changes were required.
2. **Trusted worker.** Factor the tested TUN policy and bounded active
   DNS/HTTPS readiness into the root-trusted payload, not user-imported
   experiment code. Use the existing verified shared sing-box executable.
   The controller owns fixed `tun0` addresses and routing in the managed
   namespace. Give the worker its own independent dynamic UID and private
   mounts/PIDs, and only the narrowly scoped device and CAP_NET_ADMIN
   permissions required inside that namespace. Keep the existing gateway
   mount-alias protections and verify worker identity and capabilities;
   never grant these capabilities to the host gateway or Firefox.
   Limit worker sockets to loopback TCP and required netlink, disallow
   alternate network namespaces, and confirm systemd egress filtering.
   Stage 2D.3 is a disposable acceptance candidate: `--hardened-worker`
   in [experiments/tun/live_probe.py](experiments/tun/live_probe.py) enables
   a separate dynamic UID, private PID and mount namespaces, a private
   device tree exposing only the required TUN device, CAP_NET_ADMIN alone,
   a root-owned temporary config and the existing loopback IP filter.
   It verifies the actual process, invocation ID, cgroup and attached
   device/IP BPF filters, compares the existing gateway's private path
   masks with the worker's visible paths, and repeats the protected
   data-plane/fault/cleanup checks. It is not yet a production boundary:
   the full mount-alias audit, trusted config construction and persistent
   controller lifecycle remain mandatory. No installed payload changes
   are made by this experiment. Run `test_tun_worker.py` and the live
   hardened probe before integrating the trusted worker.
   Ubuntu Stage 2D.3 acceptance at
   `b22dff6e7f8ffee62fec27f50f8f55e05afbb0bb` passed all ten worker
   tests and the live hardened probe: independent dynamic UID, only
   CAP_NET_ADMIN, private namespaces and device/IP BPF filters, protected
   DNS and matching numeric HTTPS paths, relay failure/recovery and
   complete disposable cleanup. The original managed session remained
   active.
   Stage 2D.4 places the tested TCP/DoH policy, token-scoped dynamic unit
   plan, root-generated exclusive credential, mount-alias and process
   audit, interface/default-route checks and bounded unprivileged numeric
   DNS/HTTPS readiness in the pinned controller. The probe compares
   identical DNS-resolved destinations over SOCKS and TUN and checks both
   against the initial SOCKS exit. Negative cases and prior authorization
   compatibility are covered by `test_trusted_tun.py`. At Stage 2D.4 these
   were internal primitives, not an enabled network mode. See Stage 2D.5
   below for the controller-managed experimental launch candidate.
3. **Lifecycle and fail-closed.** Add a named, token-owned `tun` component
   to controller unit tracking, stale-session detection, idle checks,
   cleanup, BPF/namespace audits and status. Expected active components
   depend on network mode; the TUN component must be absent in SOCKS mode.
   Keep the existing host gateway BPF attachments and fixed endpoint
   unchanged. Start TUN only after protected gateway/relay readiness;
   verify exact namespace, links, addresses, routes, worker and active
   protected DNS/HTTPS before starting Firefox. Stop TUN before relays
   and gateway, during failure or explicit network stop. Do not silently
   restart in another mode. Unknown processes and unknown/stale unit
   identities must block cleanup and editing, not be treated as idle.
4. **Browser and management.** Generate mode-specific preferences:
   SOCKS preserves current settings; TUN uses no browser proxy, selected
   TRR-only resolver and numeric bootstrap, with QUIC and WebRTC disabled.
   Match the validated controller mode with the sandbox preflight and
   require precisely `lo` or `lo + tun0` respectively. Display per-profile
   mode in the Manager and provide an idle-only opt-in selector. Leave
   audio permissions explicit. Do not change global Flatpak overrides.
5. **Updates and acceptance.** Update the signed/hashed package inventory
   for all trusted sources. Candidate sing-box validation and rollback
   must cover both modes before TUN is considered supported (do not
   silently authorize a candidate from SOCKS-only proof). Run controller,
   lifecycle, launcher, storage, backup, update, and installer regression
   suites before asking the desktop user to upgrade. Verify actual TUN
   browser launch, same external IP and intended DNS, both IP policies,
   parallel SOCKS/TUN profiles, explicit stop, relay/TUN/gateway/resolver
   failure, recovery, cleanup, reboot and rollback. Validate Ubuntu first,
   then Arch; ordinary UDP stays disabled.

### Stage 2D.5 — Managed experimental launch candidate

The controller advertises network contract 1. SOCKS remains the default;
TUN requires explicit profile selection. The worker starts after the host
gateway and namespace relay, installs only fixed TUN default routes after
process/credential validation, and must complete protected DNS and
matching numeric HTTPS checks before Firefox starts. An unavailable IP
check or rotating exit IP may prevent TUN startup; there is no fallback.
The controller audits the worker and topology during status and maintenance.
Network stop disables the worker first, then the relays and gateway, leaving
Firefox offline until closed. Cleanup requires all services and namespace
processes to be stopped and the original namespace identity to match.
The Manager distinguishes the active mode; its existing separate IP/DNS
diagnostic measures the SOCKS gateway, not an additional TUN data-plane test.

The private Flatpak launcher requires the profile mode to match the trusted
controller's mode and checks exact interface names. Audio remains opt-in.
A sing-box candidate trial now executes the candidate in both gateway
and TUN roles and requires DNS/TLS and matching exit checks before publishing
a proof for both modes. The administrator rejects legacy SOCKS-only proof.
Previously authorized rollback bytes are still available; a subsequent
TUN start must independently pass the full readiness gate. Live candidate
activation, rollback, concurrent profiles, desktop and fault acceptance
remain necessary before stable release.

See `test_managed_tun.py`, `test_runtime_startup.py`, `test_trusted_tun.py`,
`test_runtime_update.py` and `test_profile_network_mode.py`. Sources and
trusted pins have been updated together. Install this development revision
only for the Ubuntu acceptance run, with all managed sessions closed.
Ordinary UDP, HTTP/3 and WebRTC remain disabled.

Ubuntu 26.04 managed desktop acceptance at
`0afa6de2dc0472a2227f43e8e0ee21814a6ea59c` confirmed successful
application/controller upgrade, the advertised contract, a running dual TUN
profile with five active services and separate dynamic gateway/worker UIDs,
and a browser DNS test showing the selected Cloudflare provider. The
readiness child encountered a DNS timeout during startup: the parent
retried successfully, but the uncaught child exception triggered the
desktop crash reporter. The follow-up fixes expected probe failures to
return a diagnostic on stderr and a nonzero exit without a traceback. It
keeps the existing retry limit, identity checks and fatal exit-IP mismatch;
failed readiness still prevents browser launch. The regression explicitly
injects a DNS socket timeout and tests the actual CLI failure exit.
### Stage 2D.6 — Readiness failure handling

On 2026-12-17 the maintainer upgraded the Ubuntu installation to
`527c50feaf9cb5255de0f1afc56e3fad854302eb`. The 15 trusted-TUN tests passed,
the installer retained user data and the active controller identified the
readiness revision. The actual journal logged the first readiness DNS timeout
as a failed attempt and the resulting managed profile nevertheless had all
five services active. The diagnostic and bounded retry worked on the host.

### Stage 2D.7 — Managed TUN loss and fail-closed

On 2026-12-17 the maintainer stopped only the active profile's token-owned
TUN unit on the same revision. The supplied terminal log reported:

- Verified managed TUN session before the fault.
- Automatic gateway shutdown without a status RPC; all four network
  services became inactive.
- Firefox remained running but internet access was lost, as observed by
  the maintainer.
- The namespace contained only loopback after the TUN worker stopped.
- All six direct unprivileged TCP/UDP probes (IPv4 and IPv6, TCP/443,
  UDP/53 and UDP/443) were rejected.
- The main controller remained active.

This establishes fail-closed behavior for the tested managed TUN service
loss. It does not establish all fault cases, ordinary UDP forwarding or a
complete leak audit. The raw local test logs remain with the maintainer;
this summary omits private host and proxy details.

Still open on the managed path:

- [x] Close the offline browser, verify the namespace, session generation
  directory and BPF pins disappear, and relaunch the same profile.
  On 2026-12-17 the maintainer reported all cleanup checks passed on the same
  installed revision `527c50feaf9cb5255de0f1afc56e3fad854302eb` and internet
  access returned after relaunch.
- [ ] Explicit network stop, managed relay/gateway/upstream/DoH loss and
  recovery, including negative readiness (no Firefox launch).
- [ ] IPv4-only and successful IPv6 data delivery with a compatible upstream;
  validate both DNS policies.
- [ ] Simultaneous independent SOCKS/TUN profiles and separate settings;
  audio disabled/enabled and backup/restore regression on the candidate.
- [ ] Reboot and stale session recovery; protected runtime update and rollback
  with real dual-mode candidate proof, plus component and app maintenance.
- [ ] Complete platform and exact-artifact acceptance (Stage 6).

### Stage 2D.9 — Mount-snapshot churn during concurrent activity

On 2026-12-17 the maintainer's later controller journal reported
`Network verification failed; network stopped: Mount topology changed during gateway verification`.
The original profile was still running but all four network components had
stopped; the native-tail laboratory's profile guard correctly refused to
start. The earlier UoT-only lab itself passed, but did not check concurrent
managed profile state. The journal establishes a mount-table race, consistent
with concurrent disposable namespace mount creation or deletion; it does not
identify a specific mount operation or establish a private path exposure.

The fix keeps the full host and guest mount snapshot comparison and all
alias/mask visibility checks. Only the explicitly classified final snapshot
mismatch permits a bounded restart of the entire audit with fresh tables,
up to four attempts with short pauses. A changed worker mount namespace,
actual private alias visibility, other errors, or persistent instability
still fail closed. No check is relaxed and no mount type is ignored.
The exact previously authorized readiness revision remains an upgrade input.

The regression covers transient namespace mount churn, persistent drift,
newly exposed private aliases after retry, and immediate refusal of a
changed mount namespace. Startup phase durations are logged separately with
monotonic timing, without changing authorization, retries or readiness.
On Ubuntu/GNOME/Wayland, 2026-12-17, the maintainer supplied successful
concurrent native-tail lab output after installing the mount-retry revision
[`b72ed42`](https://github.com/ezyhook/castom-firefox/commit/b72ed427e105a493cbe3c027752606c998c16bd3).
All temporary services and namespaces were removed, and the original managed
TUN session remained active. This accepts the exercised concurrent scenario,
not every possible mount race. Persistent drift and actual exposure remain
source-tested negative cases; broader live fault acceptance is still open.

## Stage 3 — Endpoint relay simplification

The existing Unix stream relays can carry TCP-framed UDP without opening any
new host network socket type. The current kernel gateway BPF policy permits
only TCP to the fixed upstream IPv4 endpoint and rejects UDP connect/sendmsg
and IPv6 connect/sendmsg. Retain all of these rules. For the first experiment,
use sing-box [UDP over TCP v2](https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/)
on both sides of the host gateway. The remote selected upstream must support
that protocol; merely advertising SOCKS5 is not sufficient. No relay replacement
is needed for this experiment. Native UDP ASSOCIATE remains a distinct option
requiring explicit authorization of the negotiated UDP endpoint and a separate
security review.

Evaluate descriptor passing against current Unix-socket relays only if needed.
Keep host endpoint enforcement in the kernel; never replace it with a
Python-only destination check. Test listener ownership, descriptor lifetime,
peer credentials, fixed destination, concurrent profiles, cleanup and failure
of each relay. Do not assume a performance gain without measurement.

## Stage 4 — Optional UDP

Standard SOCKS5 UDP ASSOCIATE may negotiate a different UDP endpoint; a TCP
byte relay cannot carry its datagrams. Require an authenticated and explicitly
authorized endpoint with fail-closed enforcement, or a negotiated compatible
UDP-over-TCP transport. Do not broadly allow UDP on the host. A UoT peer must
support the same protocol; ordinary HTTP(S) CONNECT remains TCP-only.

Keep UDP opt-in and perform real capability and data-path tests. Reject
unsupported combinations in the manager before launch. New protocol, endpoint
and lifecycle rules require a separate security review.

### Stage 4A — Disposable UoT lab (Ubuntu live accepted)

See [experiments/udp/README.md](experiments/udp/README.md). Three temporary
network namespaces simulate the client TUN, intermediate gateway and upstream
receiver; both crossings use fixed TCP-to-Unix-socket relays. No namespace
has a physical interface, veth or route to the host. A test receiver listens on
controlled private laboratory address space for IPv4 and IPv6, including a
second port used as a negative control. The sandboxed client sends random
nonce datagrams through both UoT encapsulation hops and requires exact reply
bytes, not merely a successful local send. The lab restricts the route to
the selected UDP addresses and port, tests relay loss and recovery, loss of
TUN and cleanup. The installed controller, payload and BPF filter remain
unchanged. No real upstream credential or external UDP endpoint is used.

Seven new lab tests and the existing 15 trusted-TUN and 17 disposable-TUN
tests passed in the source workspace on 2026-12-17. The operator then ran the
live lab on Ubuntu at `2c8cb23469c039f39177a36c3019abcb8c373be6`: all seven
unit tests passed; the installed binary passed its parser check and the lab
reported two distinct datagram round trips through both UoT hops for IPv4
and IPv6, wrong-port rejection against a live receiver, failure and recovery
of the upstream stream relay, no UDP without TUN, and removal of every
disposable resource. The protected binary remained unchanged.

- [x] Ubuntu live isolated UoT lab: controlled IPv4 and IPv6 delivery, deny
  wrong port, interruption, recovery, cleanup.
- [ ] Determine the actual selected upstream protocol and exact supported
  UDP transport; prove bidirectional delivery to a controlled external
  receiver with endpoint confinement. If unsupported, leave UDP disabled.
- [ ] Implement separate explicit profile opt-in only after the external
  proof; keep gateway BPF, selected DNS, IP mode and TCP-only default.
- [ ] Cover candidate/runtime update, faults, rollback, profile concurrency
  and desktop acceptance for any new authorized transport.

### Stage 4B.1 — Native SOCKS5 tail candidate and upstream selection

The operator identified the existing local SOCKS5 process as wireproxy-awg
(2026-12-17), and subsequently supplied its embedded build metadata:
artem-russkikh/wireproxy-awg v1.0.18+dirty, revision
`84f4795ea76f9c3168a61e478d0fe0e5c3238308`, with things-go/go-socks5
v0.0.5. Do not equate SOCKS5 with UoT support. An upstream
[security report](https://github.com/windtf/wireproxy/issues/199) describes
a wildcard UDP bind in this dependency version; the
[go-socks5 v0.1.0 release](https://github.com/things-go/go-socks5/releases/tag/v0.1.0)
includes a bind-address change. The installed binary contains the reported
old dependency; dirty build metadata cannot establish actual binding
behavior or whether a local patch exists. Do not issue UDP ASSOCIATE to
the existing host listener until its actual safe binding behavior is
established. Do not log or request any VPN or proxy credentials.

The disposable lab now also has an explicit `--native-tail` variant. Both
cross-namespace links stay UoT; in the receiver namespace a separate
loopback-only adapter converts UoT to native SOCKS5 UDP ASSOCIATE toward a
controlled local proxy. Only the controlled native proxy can reach the
echo addresses. This exercises an alternative for a native SOCKS5 upstream
without touching the real wireproxy service or opening host UDP. The native
proxy is stopped and relaunched in addition to the earlier bridge tests.
An optional `--profile` confirms that the selected managed TUN session
remains active and its worker UIDs unchanged before and after the lab.
All ten UDP source tests and the 32 existing TUN tests pass. The original
live attempt was refused because the managed profile guard found the network
stopped. After the mount-retry revision [`b72ed42`](https://github.com/ezyhook/castom-firefox/commit/b72ed427e105a493cbe3c027752606c998c16bd3)
was installed, the maintainer reported live acceptance on 2026-12-17
(Ubuntu/GNOME/Wayland): two distinct datagrams for each address family through
both UoT hops and the native SOCKS5 tail, wrong-port rejection, upstream
TCP bridge loss and recovery, native peer loss and recovery, TUN loss and
complete cleanup. The guarded original managed profile remained active.
This does not authorize an adapter in the host
namespace: the negotiated UDP endpoint and socket ownership must be
explicitly verified and kernel-confined before such integration.

- [x] Identify the installed wireproxy-awg build and dependency.
- [ ] The operator has sing-box, wireproxy, wireproxy-awg, Hysteria and SSH
  SOCKS sources. Prefer sing-box with UoT v2 and UDP-capable outbound for the
  first external proof; a native UDP ASSOCIATE path remains separate.
  Plain SSH dynamic SOCKS stays TCP-only. Hysteria2 SOCKS supports UDP when
  enabled, but is not assumed to implement UoT. Do not claim compatibility
  from the listener name or a TCP handshake alone.
- [ ] Capability policy remains explicit opt-in (TCP-only default, UoT only
  after real UDP proof, native only after separate egress/binding review).
  Do not auto-fallback from one UDP transport to another.
- [x] Live isolated native-tail delivery/fault/recovery and unchanged
  managed TUN session.
- [ ] Real upstream/controlled external UDP proof; preserve fixed TCP
  egress of the current gateway, no arbitrary host UDP relay.
- [ ] Separate security review for dynamic native UDP relay endpoint
  authorization (including bind address and lifetime).

### Stage 4B.2a — Real upstream UoT capability probe

On 2026-12-17 the maintainer identified a sing-box loopback listener on
port 1099, distinct from the existing managed gateway. Its outbound
protocol and policy are not yet established. The first test is intentionally
upstream-only, before changing the managed profile, host relays or BPF:

- [x] Implement the development-only non-root
  [upstream probe](experiments/udp/probe_upstream.py). It uses the official
  UoT v2 connected wire format (SOCKS5 CONNECT to the sentinel, then fixed
  destination and length-framed data), and two RFC 8489 public STUN binding
  transactions. The target is the documented Cloudflare UDP STUN endpoint.
  The sole connection is numeric loopback TCP to the selected port.
  After connection, seccomp denies new sockets and connections; IPv4/IPv6
  UDP socket denial is tested before any request. No UDP ASSOCIATE, client
  resolver, or fallback route. The STUN mapped addresses must match the
  SOCKS HTTPS exit; different egress addresses require manual policy review.
- [x] Eight source tests passed, including a complete isolated CLI exchange
  with a fake loopback protocol peer, rejection of exit mismatch, and actual
  seccomp socket denial. Ten earlier UDP lab tests also passed. Source
  readiness review passed; no actual external peer was tested here.
- [x] Maintainer live test through 1099, Ubuntu, 2026-12-17,
  [`0247976`](https://github.com/ezyhook/castom-firefox/commit/02479767012108b99a2b26e4ba14215c9f460671):
  all eight tests passed, HTTPS reachable, seccomp denied IPv4/IPv6 UDP
  socket creation, two real STUN binding exchanges succeeded through
  UoT v2, both mapped addresses matched the SOCKS HTTPS exit. No actual
  IP values are recorded. The operator has not yet identified the
  selected listener's outbound protocol or confirmed its protected route.
- [ ] Confirm intended upstream outbound (no secrets).
- [x] Stage 4B.2b: live temporary end-to-end TUN/UoT test using the proven
  upstream with kernel-confined fixed TCP egress, no direct UDP, failure
  and recovery, cleanup and concurrent managed profile state (see below).

See the [lab instructions](experiments/udp/README.md#stage-4b2a-first-real-upstream-capability-check).
The STUN probe does not establish whether the upstream uses a protected
outbound or a direct route; verify the operator's outbound selection.
The disposable lab does not enable installed-profile UDP; Stage 4C is separate.

### Stage 4B.2b — Real external TUN/UoT, disposable host relay

- [x] Source candidate: two isolated namespaces (client lo+TUN and gateway
  lo-only), two UoT v2 hops, exact numeric IPv4 STUN target from same SOCKS
  protected HTTPS DoH, and a disposable host Unix/TCP relay. The relay has
  an independent frozen endpoint map with all four installed protected
  BPF socket filters and systemd IP filters, zero capabilities, and a
  pre-forwarding gate with exact positive TCP and negative TCP/UDP probes.
  No managed controller or its BPF pins are modified.
- [x] Source regressions: eight end-to-end lab policy/control tests, nine
  upstream protocol tests, ten earlier UDP lab tests, sixteen trusted TUN
  tests; source review ready. This execution environment has not exercised
  the actual host BPF attachment, sing-box namespace or remote STUN path.
- [x] First Ubuntu attempt (2026-12-17, `5cfba3d`): eight tests passed
  and the original profile was active, then the protected DoH JSON question
  check failed before any disposable namespace, service, or BPF pin was
  created. This was not a data-plane or BPF failure. The exact JSON
  representation was not captured.
- [x] Parser correction: compare canonical ASCII DNS names (case-insensitive,
  optional single trailing root dot) and exact question type A, allowing
  unrelated JSON fields. Accept only public IPv4 A records on the verified
  question's bounded, unambiguous CNAME chain; reject private, unrelated,
  malformed or ambiguous answers. Ten external-lab tests and the existing
  35 UDP/trusted-TUN tests passed before the live retry.
- [x] Ubuntu live (2026-12-17, [560ebf0](https://github.com/ezyhook/castom-firefox/commit/560ebf08b7f95d85680b46afa5bd9b2494f18bad)):
  all ten source tests passed. Actual frozen fixed-endpoint BPF gate and
  host socket denials verified; isolated client lo+tun0 and gateway lo only;
  two real external IPv4 STUN datagrams over both UoT hops matched SOCKS
  HTTPS. External UDP failed when only the disposable host relay stopped,
  while the numeric upstream control remained reachable. Full BPF gate
  reverified and UDP recovered. Direct IPv4 UDP was rejected without TUN.
  All disposable resources and BPF pins were removed; guarded original
  managed TUN session and protected binary were unchanged.
- [ ] Actual external IPv6 and managed UDP lifecycle acceptance remain
  separate. The external lab does not prove upstream VPN selection.

### Stage 4C — Managed optional IPv4 UDP over TCP v2

- [x] Source candidate: separate versioned UDP contract, explicit per-profile
  opt-in only for TUN + SOCKS5, existing payload and controller revisions
  preserved for the installer, CLI/Manager selection, launcher matching,
  archive/backup preservation and opt-in reset for new clones/imports.
  Legacy SOCKS and TCP-only TUN requests and configurations remain unchanged.
- [x] Source candidate: root-constructed UoT v2 on both protected SOCKS
  hops, only public numeric IPv4 UDP destinations, deny special/local/
  multicast IPv4, IPv6 UDP, and external DNS/DoT/mDNS/LLMNR ports. TUN
  port 53 is still intercepted to the configured DoH; no native UDP
  association or direct fallback. All existing fixed-endpoint host BPF
  hooks remain unchanged. QUIC and WebRTC preferences remain disabled.
- [x] Source candidate: before browser launch and after TCP readiness,
  run two distinct unprivileged STUN Binding exchanges to the numeric
  address resolved through protected DoH; require both mapped IPv4s to
  match the HTTPS control, exact transaction validation, bounded retries
  and fresh gateway/worker audit. A failure stops startup, never silently
  downgrades. Manager reports verification at start, not continuous UDP
  liveness. Source regressions include policy/contract, STUN and DNS parsing,
  worker order, profile edits and launch gates.
- [x] Ubuntu installation and managed launch (2026-12-17,
  [ae1fab7](https://github.com/ezyhook/castom-firefox/commit/ae1fab754fd929592cb183448cd6d555aeeae26e)):
  eight managed UDP tests, six managed TUN tests and three profile-mode
  tests passed. Installer retained user data and activated/enabled
  `tun-managed-v1-udp` with UDP contract 1. The separate IPv4 UDP
  profile subsequently reported a live browser, all five services active,
  distinct gateway/worker UIDs, the four custom BPF socket hooks plus
  the systemd filters, and `network_mode=tun`, `udp_mode=uot-v2`,
  `udp_verified_at_start=true`. The latter attests successful startup
  protected DNS, HTTPS parity and two matching STUN transactions according
  to the pinned controller's startup gate. No endpoint IPs or credentials
  are recorded. Browser observations are recorded separately below.
- [x] Ubuntu post-start managed transport (2026-12-17, `ae1fab7`):
  unprivileged installed controller probes succeeded in the active
  namespace with lo and tun0 only, IPv4 default via tun0. Protected
  DNS and numeric HTTPS via SOCKS and transparent TUN succeeded; two
  independently validated real STUN replies matched both HTTPS exit
  IPv4s. No endpoint addresses recorded. The tun0 IPv6 link-local
  address does not establish IPv6 Internet forwarding; no IPv6 route
  or external IPv6 claim is made.
- [x] Ubuntu startup timing evidence (`ae1fab7`): two successful launches
  totaled 5517 and 5932 ms; TUN data plane 2188 and 2143 ms; UDP
  readiness 921 and 892 ms; browser process 1127 and 1307 ms. Both
  TCP readiness probes passed on attempt 1. This is a two-launch
  observation, not a controlled comparison with the earlier different
  upstream/profile TCP-only timing.
- [x] Ubuntu Firefox browsing and DNS observation, 2026-12-21. The
  maintainer reported both profiles after the [ffb3037](https://github.com/ezyhook/castom-firefox/commit/ffb3037312d842285f0295836f39cc5bf017ae37)
  installation using the [3ca64db](https://github.com/ezyhook/castom-firefox/commit/3ca64dbae7d4021bd7b8158fba5a81ffb33159f7)
  procedure. Both Firefox windows loaded the BrowserLeaks DNS page.
  One run showed nine resolvers and the other eight. Each showed
  Cloudflare as the sole resolver operator. The screenshots do not label
  profile names. No address, location or screenshot is retained here.
  This sample cannot establish leak freedom for all traffic or browser
  IPv6 connectivity.
- [ ] Compare the browser IPv4 in each session with its fresh Manager
  gateway result. The supplied screenshots omit those Manager reports.
- [x] Ubuntu managed host-relay fault and independent profile (reported
  2026-12-18, `ae1fab7`): both the UDP-enabled and TCP-only managed
  profiles were active with BPF before the fault; control HTTPS succeeded.
  Stopping only the exact-generation UDP host relay led to all four of
  its network services becoming inactive before the test's post-fault
  status RPC. Only lo remained in its namespace; direct IPv4/IPv6 TCP
  to port 443 and UDP sends to ports 53 and 443 all failed with expected
  denial errors. Firefox stayed active but disconnected. The independent
  TCP-only profile retained managed/BPF status and successful HTTPS.
  The UDP startup proof and startup exit field remained historical,
  not a current-network indication. No endpoint addresses recorded.
- [x] Ubuntu cleanup after the managed UDP host-relay fault (maintainer
  report, 2026-12-18): `idle udp-test` returned PASS; the exact namespace
  under /run/netns, /run/castom-firefoxd/runs/udp-test and
  /sys/fs/bpf/castom_firefoxd/udp-test were absent. Subsequent status
  reported all five services inactive, no PIDs and `managed=false`.
  Concurrent `release-test` remained managed with all five services
  active and BPF hooks reported. No protected HTTPS probe was supplied
  after this cleanup, and the installed commit was not re-attested.
- [x] Ubuntu relaunch state (maintainer report, 2026-12-18, following
  the `ae1fab7` installation, revision not independently rechecked).
  Both profiles were managed with browsers present, all five services
  active and BPF output present. The relaunched `udp-test` reported TUN,
  UoT v2, distinct gateway and worker UIDs and `udp_verified_at_start=true`.
  Concurrent `release-test` retained TUN with UDP off.
- [x] Development tooling and Manager fix (2026-12-18,
  [34f45c8](https://github.com/ezyhook/castom-firefox/commit/34f45c8e357d2fc9e7fc9cfb84b573aa0ecb2613)).
  Added the paired check above. Reproduced the Manager rejecting the
  controller's successful SOCKS and TUN trial. Layout 2 now requires the
  current reply with a valid IPv4 address. The legacy gateway-only reply
  is confined to layout 1. The source suite completed all 35 current
  suites with 306 tests passing and seven root simulations skipped.
  Source integrity review passed. Live activation and rollback remain open.
- [x] Ubuntu post-relaunch delivery, reviewed 2026-12-20 at checkout
  [f80fdfd](https://github.com/ezyhook/castom-firefox/commit/f80fdfd4ce5987ece18bdb0f8f9bc9bbae9c4dc9).
  The initial 2026-12-18 attempt at `3811122` lacked permission to read
  the namespace path. The maintainer reran the corrected check and all
  four checks passed. Both profiles had protected DNS and matching SOCKS
  and transparent TUN HTTPS exits within each profile. Two distinct STUN
  transactions matched the UDP profile's current HTTPS exit. Both sessions
  remained active with separate namespaces and BPF hooks. The checkout
  identifies the diagnostic code. This run did not independently verify
  the installed revision, Firefox DNS behavior or upstream VPN selection.
- [x] Development check permission fix (2026-12-18,
  [5fdb45c](https://github.com/ezyhook/castom-firefox/commit/5fdb45c3a058e58c2f2c67e0f857e0980a50d405)).
  Read the namespace inode with `sudo -n stat` and validate its value.
  Network probes still run as the desktop user with capabilities removed.
  Reproduced the reported permission error in a targeted regression,
  then all ten managed UDP tests passed. The host rerun is recorded above.
- [x] Managed fault check added on 2026-12-20 in
  [4a80298](https://github.com/ezyhook/castom-firefox/commit/4a80298662267315fc1146a9b7d536fb26ba5105).
  All 20 targeted source tests passed, including simulated shutdown,
  session replacement, a stalled shutdown and inconclusive packet probes.
  Live fault results are tracked below.
- [x] On 2026-12-20, reproduced the control timeout outside Firefox via
  the selected upstream. A listening socket alone did not establish
  forwarding. The other upstream passed both HTTP checks.
- [x] [e7a99c7](https://github.com/ezyhook/castom-firefox/commit/e7a99c737c26b9fd83302241fb51f15254f5515f)
  adds localized Manager guidance for initial IP check timeouts while
  retaining the original curl detail. Verified both languages in a simulated
  launch failure. All six Manager health and eight application update tests
  passed along with source integrity review. Live UI verification remains open.
- [x] TCP-only control recovered on Ubuntu, reported 2026-12-20.
  After the earlier 8002 ms timeout and proxy panel issue, `release-test`
  was again managed with BPF and passed protected DNS and matching SOCKS
  and TUN HTTPS checks both before and after the UDP worker stop.
- [x] Ubuntu managed UDP TUN worker loss, reported 2026-12-20 with
  [diagnostic checkout 191e563](https://github.com/ezyhook/castom-firefox/commit/191e563523fc182e21289fa0fa4593b0f1ed7af6).
  Before the fault, both profiles passed fresh DNS and HTTPS checks.
  Two STUN replies matched the UDP profile's HTTPS exit. The script stopped
  only the current `udp-test` TUN unit. It observed all four network units
  inactive in systemd before its first post-fault status request. The
  browser remained active with only loopback in the original namespace.
  All six direct IPv4/IPv6 probes (TCP 443, UDP 53 and 443) were denied.
  The TCP-only control retained its session and passed fresh HTTPS checks.
  This run did not independently verify the installed revision or test
  cleanup after closing the disconnected browser.
- [x] Ubuntu managed UDP namespace relay loss, reported 2026-12-20.
  The script stopped only `relay-netns` in the current UDP session.
- [x] Ubuntu managed UDP gateway loss, reported 2026-12-20.
  A separate run stopped only the `dns` unit (the sing-box gateway).
  Both runs passed protected DNS and matching SOCKS/TUN HTTPS for both
  profiles, plus two STUN transactions matching the UDP exit before
  each stop. The script observed four inactive network units before its
  first post-fault status request. The browser stayed active with only
  loopback and six direct IPv4/IPv6 TCP/UDP probes denied in each run.
  The TCP-only control retained its session, BPF and fresh HTTPS.
  The [diagnostic code](https://github.com/ezyhook/castom-firefox/blob/191e563523fc182e21289fa0fa4593b0f1ed7af6/experiments/udp/check_fault.py)
  matches the last reported checkout. These outputs did not re-attest
  the checkout or installed revision. All four individual service-stop
  scenarios have now passed.
- [x] [db3f979](https://github.com/ezyhook/castom-firefox/commit/db3f9794f103011eb59b344f5f346b87ca075bf6)
  adds an opt-in comparison of enabled and disabled UDP on 2026-12-20.
  All 22 targeted source tests passed. A separate simulation exercised
  the namespace guard and controller DNS/STUN parsers with synthetic data.
- [x] Ubuntu UDP-off comparison, reported 2026-12-20. The maintainer ran
  the [paired diagnostic](https://github.com/ezyhook/castom-firefox/blob/8ec7f6c85dee349a7fed71a5789bb5f62103dcba/experiments/udp/check_managed.py)
  with `--check-udp-off`. At one numeric IPv4 STUN destination, `release-test`
  received `ECONNREFUSED` twice on separate sockets and passed protected
  DNS and matching SOCKS/TUN HTTPS before and after the attempts.
  In `udp-test`, both pairs of STUN responses matched its HTTPS exit.
  The original sessions retained separate namespaces and BPF hooks.
  The checkout reported up to date without printing a SHA. The link pins
  the diagnostic at review, not the installed runtime. Different upstreams
  are possible, so the exact rejection point and host egress remain unproven.
- [x] [e732358](https://github.com/ezyhook/castom-firefox/commit/e7323588ba9f4717a6c1a1267fdab451140b86ef)
  adds an incompatible upstream diagnostic on 2026-12-20. All 37 current
  suites completed with 321 tests passed and 7 privileged tests skipped.
  Eight tests cover loopback SOCKS traffic and simulated controller outcomes.
- [x] Ubuntu incompatible upstream refusal, reported 2026-12-21, diagnostic
  checkout [bdc20af](https://github.com/ezyhook/castom-firefox/commit/bdc20af6cfc6cbeec328aa3b36c27db4e9b9b6fe).
  The temporary SOCKS5 peer explicitly rejected UoT v2 CONNECT. The
  controller reported the mandatory UDP readiness failure before the
  browser launch step. The probe confirmed idle units and no remaining
  namespace, session directory or BPF pins. Both original profiles kept
  their distinct namespaces, worker identities and BPF hooks. Protected
  DNS and matching SOCKS/TUN HTTPS passed on each side before and after,
  with two matching STUN responses per round for the enabled profile.
  The reported SHA identifies the diagnostic checkout only.
- [x] [5d68240](https://github.com/ezyhook/castom-firefox/commit/5d68240c4eaf58ecfb819981e597a487f4e8b571)
  adds an isolated policy check on 2026-12-21. The 38 current suites
  completed with 329 tests passed and 7 privileged tests skipped.
  Eight new tests include loopback framing, control ordering, refusal
  criteria, startup defaults, namespace guards and cleanup. Namespace
  removal is now verified as root when `/run/netns` restricts access.
- [x] Ubuntu installed defaults, 2026-12-21, diagnostic checkout
  [9001dd8](https://github.com/ezyhook/castom-firefox/commit/9001dd8121b14b81da7b423b2bb901ca19842da8).
  The installed profile and launch builders omitted the UDP opt-in.
  The installed TUN and gateway builders defaulted to UDP off.
  This did not exercise Manager profile creation or re-attest the installation.
- First isolated dual-stack policy check. The same Ubuntu run stopped at the fifth TUN
  case, 169.254.1.42 port 19042. Neither an explicit socket rejection
  nor an outbound connection was observed within four seconds. The
  remaining cases, trailing control, gateway and final binary digest
  comparison were not reached. Disposable cleanup passed.
- [x] Diagnostic update [ea2320a](https://github.com/ezyhook/castom-firefox/commit/ea2320a4b0339bc357c8bf76755d9aebef65eace),
  2026-12-21. Keep silent cases inconclusive, continue through both
  matrices and expose route, counter and scoped journal evidence.
  Check for the installed link-local reject rule on both hops. All
  38 current suites completed with 334 tests passed and 7 privileged
  tests skipped. Local socket tests distinguished silence from an
  outbound connection.
- [x] Ubuntu isolated gateway 15/15 and 11 explicit TUN denials on
  2026-12-21 at diagnostic checkout [598aabb](https://github.com/ezyhook/castom-firefox/commit/598aabbc5cfeecb26799dde4595b9bc719f97dba).
  Public IPv4 controls passed before and after each series. The TUN
  link-local probe remained inconclusive. Both configurations had the
  reject rule. The route used tun0 with TX and RX deltas of two each.
  No outbound connection or journal destination mention was observed.
  Interface counters cannot identify this datagram. Cleanup and the
  protected binary digest comparison passed. The installed version was
  not printed.
- [x] Source analysis and fix [e74b41e](https://github.com/ezyhook/castom-firefox/commit/e74b41e4cf5fa4835f8dd0c2d95853bbfe73387d),
  2026-12-21. [sing-box v1.14.8](https://github.com/SagerNet/sing-box/blob/v1.14.8/go.mod#L58)
  selects [sing-tun 5ecc80f](https://github.com/SagerNet/sing-tun/blob/5ecc80f39d21a450778c3ed461c70c947e7e01e4/stack_gvisor_filter.go#L71-L75).
  Its gVisor link filter writes non-global-unicast packets back before
  normal forwarding. This is consistent with the timeout. The new
  controller revision `tun-managed-v1-udp-link-local` installs a priority 1
  IPv4 UDP prohibit rule for 169.254.0.0/16 in UoT profile namespaces,
  including port 53. It audits the rule and requires a permission denial
  on a datagram-free socket connect before the STUN check. TCP and
  UDP-off sessions retain their prior routing. The previous controller
  revision remains recognized. All 38 current suites completed with
  339 tests passed and 7 privileged tests skipped.
- [x] Ubuntu isolated candidate guard, 2026-12-21, diagnostic checkout
  [0e5f0f8](https://github.com/ezyhook/castom-firefox/commit/0e5f0f888a16ac57fed6da729b278e6ee667dfe0).
  The maintainer reported sing-box 1.14.9, kernel 7.0.0-48-generic,
  iproute2 6.19.0 and libbpf 1.6.3. The disposable namespace with
  `--candidate-link-local` passed 12/12 TUN and 15/15 gateway denials
  with public IPv4 controls. Both UDP connect and sendto returned
  EACCES for 169.254.1.42. The TCP route stayed on tun0. Defaults,
  configured rejection, cleanup and unchanged binary digest passed.
  [sing-box 1.14.9](https://github.com/SagerNet/sing-box/blob/v1.14.9/go.mod#L58)
  selects [sing-tun 9920e84](https://github.com/SagerNet/sing-tun/blob/9920e8469dfcd801b16c6f91c22d8c06df0d6556/stack_gvisor_filter.go#L71-L75)
  with the same early writeback path. The earlier unguarded timeout
  remains distinct from this verified kernel denial.
- [x] Managed guard diagnostic [f6efee6](https://github.com/ezyhook/castom-firefox/commit/f6efee6063239a6c81b8bb11e38f482f30398328),
  2026-12-21. All 38 current suites completed with 344 tests passed
  and 7 privileged tests skipped. Three additional simulations with
  the ae1fab7 payload and previous UDP controller passed upgrade,
  service failure rollback and interrupted publication recovery.
  The legacy Firefox update harness passed after refreshing the local
  test copy from GitHub. Legacy Flatpak migration tests could not run
  successfully here because /usr/bin/rsync was missing.
- [x] Ubuntu/GNOME managed upgrade and guard acceptance, 2026-12-21,
  [ffb3037](https://github.com/ezyhook/castom-firefox/commit/ffb3037312d842285f0295836f39cc5bf017ae37).
  With both profiles idle the installer backed up the application and
  upgraded `tun-managed-v1-udp` to `tun-managed-v1-udp-link-local`.
  User data was retained. The final state was active and enabled with
  no pending transaction. The installed controller matched the checkout.
  The installation check passed, including the independent Firefox store
  and all three profile launchers. Both protected binary digests stayed
  unchanged and sing-box reported 1.14.9.
  After launch, `check_managed.py --check-link-local` observed EACCES
  for a link-local UDP connect in the UoT session, no priority 1 rule in
  the TCP-only session and TCP routes via tun0 in both. Each session
  completed a fresh periodic audit and retained separate namespaces,
  BPF hooks, protected DNS and matching SOCKS/TUN HTTPS. Two UoT STUN
  replies matched the current HTTPS IPv4. The earlier disposable run
  covers sendto. The managed run did not send link-local data.
- [x] Browser acceptance preparation, 2026-12-21,
  [ddec2f6](https://github.com/ezyhook/castom-firefox/commit/ddec2f66584dd9583dea2cafd7dfad6396df03bf).
  The staged UoT launcher test checks Firefox proxy and DoH settings.
  Simulated Manager reports for both TUN modes use the current gateway
  IPv4 and active resolver and leave IPv4 unavailable on request failure.
  All 38 current suites completed with 345 passes and 7 root-only skips.
  Live browser observations are still required.
- [x] Protected UoT component trial implementation, 2026-12-21,
  [b0d5f1b](https://github.com/ezyhook/castom-firefox/commit/b0d5f1b22d4621492f33f49d3ad1f075fc607164).
  Manager and CLI select one available SOCKS5 proxy assigned to a
  non-archived UoT profile when any exist. The controller runs the
  candidate as gateway and TUN worker in a disposable IPv4 session,
  including the link-local guard, protected DNS, HTTPS and two STUN
  replies. No fallback to a TCP trial after failure. The administrator
  matches the requested activation mode to a fresh protected proof
  bound to the binary digest and current authorization. Existing
  TCP-only installations keep their automatic trial. Rollback retains
  its offline recovery path. See [ROOT-RUNTIME.md](ROOT-RUNTIME.md).
  All 38 current suites completed with 349 passes and seven root-only
  skips. Simulations covered missing UDP readiness, cleanup, mixed-mode
  proxy selection, proof mismatch, activation and rollback. Three
  additional simulations covered the installed link-local revision
  upgrade, service failure recovery and interrupted publication.
- [x] Ubuntu/GNOME protected trial on 2026-12-26 at [dd40e2a](https://github.com/ezyhook/castom-firefox/commit/dd40e2acbb3beef3c5eed96ef7dc640fa467fe59).
  The maintainer upgraded from the link-local revision to
  `tun-managed-v1-udp-trial`. Installation verification, controller/admin
  source comparison, active/enabled systemd state and data retention
  passed. The retained sing-box 1.14.8 was staged while 1.14.9 remained
  active. `updates trial` returned the protected SOCKS/TUN UoT v2 success
  and an `activate-uot` instruction for the exact staged hash. Successful
  return includes the controller's disposable cleanup gate. Both
  authorized hashes remained unchanged; both named profiles were idle
  afterward and the controller was active. No actual activation or
  rollback was attempted in this run.
- [x] Ubuntu/GNOME protected activation and rollback on 2026-12-26.
  The installed controller and administrator matched the checkout
  (implementation [dd40e2a](https://github.com/ezyhook/castom-firefox/commit/dd40e2acbb3beef3c5eed96ef7dc640fa467fe59)).
  Both profiles were idle, the retained candidate digest matched and
  the UoT proof was fresh. Polkit `activate-uot` activated 1.14.8
  and retained 1.14.9, with exact API and on-disk binary digests,
  active/enabled service and consumed candidate/proof. The relaunched
  profiles passed protected DNS, matching SOCKS/TUN HTTPS, UoT STUN
  before and after the TCP-only comparison, two ECONNREFUSED results
  in UDP-off mode and independent namespaces/BPF hooks. After both
  sessions became idle, Polkit rollback restored the exact 1.14.9
  and retained 1.14.8 digests and active/enabled state. The restored
  pair passed the managed DNS/HTTPS, STUN and separate namespace/BPF
  checks after relaunch. This accepts the retained-artifact protected
  activation and rollback, not a new release download or the entire
  graphical updater workflow.
- [ ] Confirm intended upstream outbound, actual external IPv6 (separate
  feature), Arch/Hyprland acceptance and real HTTP/3/WebRTC decisions.


### Startup performance follow-up

The maintainer observed longer Firefox startup on the integrated TUN mode.
The current controller performs an initial required SOCKS HTTPS exit check,
worker/configuration/topology audits, a protected DNS lookup, and separate
numeric HTTPS checks over SOCKS and TUN before starting Firefox. A failed
readiness attempt includes a bounded timeout and retry delay. This adds
work compared with the earlier loopback-only browser proxy. The live journal
already showed a DNS timeout followed by a successful retry. The new
monotonic startup log quantifies the readiness cost; the initial timeout
is consistent with the previously observed DNS/interface convergence race.
It does not establish a fresh DNS-specific failure without the error line.

- [x] Exact-generation journal timeline from one real managed TUN launch:
  0.63 s from gateway service start to namespace relay active, 1.54 s from
  relay active to TUN service start, 9.04 s from TUN service start to browser
  service start (11.21 s total from gateway start). The controller reported
  an initial DNS readiness timeout on this launch. These are service
  boundaries, not measured window-render times.
- [x] Live monotonic measurements (Ubuntu, 2026-12-17, `b72ed42`):
  total 10.885 s; TUN data plane 7.761 s, first failed readiness attempt
  4.069 s, second successful readiness probe 2.436 s; initial SOCKS IP
  1.247 s; browser process 0.712 s; post-launch audit 0.099 s.
  These are controller durations, not rendered-window timings.
- [x] Source candidate: first unprivileged readiness probe makes one short
  DNS attempt (1 s), then retransmits on timeout only, using a fresh socket
  and DNS transaction within the original DNS time budget. Later parent
  attempts keep the original single-query timeout. No fallback resolver,
  route, port, TLS validation, exit-IP comparison, or worker audit is
  removed. The parent still has its original bounded attempts and verifies
  the worker before every child and after success.
- [x] First optimized Ubuntu launch accepted (2026-12-17,
  [`0516a72`](https://github.com/ezyhook/castom-firefox/commit/0516a722abfa38c09a05fda8e3318ce8426ae931)).
  All 16 trusted-TUN tests passed on the maintainer host, then the pinned
  controller upgrade completed with user data retained, active/enabled,
  no pending transaction, and the expected network contract. Total startup
  6.892 s versus 10.885 s (3.993 s, 36.7% improvement); TUN data plane
  3.750 s versus 7.761 s; first readiness probe succeeded in 3.629 s;
  initial SOCKS IP 1.345 s, browser process 0.711 s and post-launch audit
  0.097 s. One launch per revision is not a statistical performance
  benchmark; these are controller timings, not window-render measurements.
- [ ] Repeat-launch and remaining live fail-closed, exit-IP mismatch and
  exact-artifact acceptance checks remain release gates. The source tests
  exercised bounded readiness and fatal mismatch on the installed candidate.
  Never bypass data-plane readiness or reduce confinement for a faster launch.

## Stage 5 — QUIC and WebRTC

Only consider enablement with a validated UDP path. Test HTTP/3 separately
from HTTP/2 fallback and STUN/TURN/WebRTC using controlled endpoints. Review
ICE candidates, local address disclosure and real exit IP. Microphone and
camera require separate review; audio permission does not imply consent to
recording at a website.

- [x] Source diagnostic [006da0f](https://github.com/ezyhook/castom-firefox/commit/006da0f1e158aa7081b96fc2b3650ef3ddcb7ff2), 2026-12-26. The checkout-only
  [managed QUIC check](experiments/udp/README.md#managed-http3-transport-check-stage-5)
  sends a pinned IPv4 TLS DoH query through each existing TUN namespace
  with root privileges dropped and no curl proxy or configuration file.
  HTTP/3-only requires actual HTTP/3 metadata, HTTP 200 and a matching
  DNS response; HTTP/2 positive controls and preserved session
  identities are required. The TCP-only sample must not negotiate
  HTTP/3. A timeout is a bounded negative observation, not an explicit
  rejection. All 39 current suites completed with 357 passes and seven
  privileged skips, including eight new diagnostic tests.
- Ubuntu diagnostic attempt, 2026-12-26, [5ceca8e](https://github.com/ezyhook/castom-firefox/commit/5ceca8e104ee5711a63653875f3d547eab64b84d).
  System curl 8.18.0 (Ubuntu security-patched 8.18.0-1ubuntu2.9)
  advertised HTTP2 but not HTTP3. The check returned INCONCLUSIVE at
  feature detection before any namespace transport probes. This is
  a tool capability limitation, not evidence of failed QUIC transport.
- [x] Compatibility diagnostic [0123ac4](https://github.com/ezyhook/castom-firefox/commit/0123ac4263f5f63c1739d9532dcba40a9e04fd4f), 2026-12-26.
  Review the identical upstream 1.14.8 and 1.14.9
  [fetch](https://github.com/SagerNet/sing-box/blob/v1.14.9/cmd/sing-box/cmd_tools_fetch.go)
  and [HTTP/3 client](https://github.com/SagerNet/sing-box/blob/v1.14.9/cmd/sing-box/cmd_tools_fetch_http3.go)
  implementations. The `http3://` scheme uses a dedicated HTTP/3
  transport with UDP dialing, without the TCP client. When curl lacks
  HTTP3, the check selects a reviewed, currently authorized sing-box
  QUIC binary and validates its digest prior to the probes, inside
  the HTTP/3 samples and after the paired run. A minimal stdin
  configuration has a pinned hosts mapping and no inbounds; no new
  binary or installed configuration is needed. The short-lived fetch
  process must return an HTTPS Cloudflare trace reporting actual
  HTTP/3. Two UoT trace exits must match curl's HTTP/2 exit and the
  control must retain its HTTP/2 exit. A TCP-only successful fetch
  or response bytes fail; an attempted dial with a transport error
  or bounded silence is only a negative sample. The original curl
  DoH path is preserved when supported. All 39 current suites
  completed with 365 passes and seven privileged skips, including
  16 targeted diagnostic tests. No protected sing-box binary was
  available for a live fetch run in the source test environment.
- Ubuntu sing-box HTTP/3 trace attempt, 2026-12-26,
  [bedd6ef](https://github.com/ezyhook/castom-firefox/commit/bedd6efd2351f5edfa0eefee19bbb1b9f1065da5).
  The diagnostic recognized authorized sing-box 1.14.9 and passed
  both initial HTTP/2 trace controls. The first UoT profile H3 trace
  did not return a confirmed response (`no-response`). The script
  stopped before its TCP-only negative, second H3 positive or final
  session/digest checks. This is inconclusive, not proof of UDP/443
  blocking, MTU failure, or a regression in the previously verified
  small STUN delivery. The installed policy permits numeric public IPv4
  UDP/443 and denies the previously reviewed excluded destinations;
  no production network permission is changed.
- [x] Targeted DoH3 path comparison [6a22485](https://github.com/ezyhook/castom-firefox/commit/6a2248553b58febc3e61d5324d427302c76cd4fc), 2026-12-26.
  Review the [upstream H3 DNS transport](https://github.com/SagerNet/sing-box/blob/v1.14.9/dns/transport/quic/http3.go)
  (identical for 1.14.8 and 1.14.9), including numeric UDP dialing,
  h3 ALPN, TLS validation, 1200-byte InitialPacketSize and HTTP 200
  DNS wire response parsing. A short-lived HTTPS fetch forces a fresh
  lookup through the only configured H3 resolver with no network DNS
  fallback or cache. The protected binary and namespace are verified.
  Compare direct TUN lookup with explicit local SOCKS5 UoT v2
  detour if the TUN lookup is unconfirmed; the exact relay dial log
  and lookup success are required for relay confirmation. The relay
  bypasses the TUN worker only for the DNS UDP flow and retains the
  managed gateway and host BPF restrictions. The subsequent HTTPS
  IPv4 must match the initial protected HTTPS/STUN exit. On a
  successful direct lookup require a TCP-only negative sample between
  independent positive UoT lookups. Preserve both namespaces, BPF,
  authorization and exact binary digest and recheck control HTTPS.
  No new service, packages or browser preferences. All 40 current
  source suites completed with 376 passes and seven privileged skips,
  including eleven targeted path tests. This environment did not have
  a protected sing-box installation for live path execution.
- [x] Ubuntu live paired DoH3 comparison, 2026-12-26,
  [d2e7efb](https://github.com/ezyhook/castom-firefox/commit/d2e7efba1891fa99f4895352f5ffbbabc96c12f2).
  Authorized sing-box 1.14.9; both protected DNS and SOCKS/TUN HTTPS
  controls passed, as did the fresh small UDP STUN control.
  Both direct UoT DoH3 lookups succeeded (TUN MTU 1400), with
  subsequent matching HTTPS IPv4. Between them the TCP-only TUN
  lookup returned no DNS response. The control retained protected
  DNS/HTTPS, both namespaces and BPF hooks remained intact, and
  the binary was unchanged. No relay comparison was necessary.
  The operator found no explicit UDP restrictions in the proxy
  panel; the intended outbound type and actual egress path are
  not proven. The bounded negative sample does not establish
  explicit rejection or absence of a handshake or leak. This
  confirms H3 DNS transport, not the earlier unconfirmed web
  HTTP/3 trace or actual Firefox negotiation.
- [x] Experimental browser opt-in source implementation
  [5e60f8f](https://github.com/ezyhook/castom-firefox/commit/5e60f8f49e98fbda2e729e852f1de6534ae5f02c).
  Strict optional boolean `http3` (absent by default) requires
  explicit TUN plus UoT v2. Create/edit CLI and the manager expose
  the separate choice; only an idle profile may change it. UDP-off
  clears the choice, changing upstream requires explicit selection
  (the GUI clears it), and clone/import clears the permission.
  Restore of the same profile preserves its configuration. The
  manager reports H3 opt-in, not protocol negotiation. The
  existing managed preference check and launch contract remain;
  RPC, trusted controller, BPF, DNS and WebRTC are unchanged.
  The current payload manifest includes the preceding revision
  for upgrade recognition. Disable the opt-in before reverting
  to a payload that does not understand the field.
  All 40 current source suites completed with 377 passes and seven
  privileged skips (384 tests); the five profile-mode integration
  tests include managed preference output, idle rejection,
  invalid combinations, disabling and proxy changes, clone/import
  reset, and encrypted restore/rollback. All payload hashes match.
  No real GTK/Firefox launch or protected runtime was exercised
  in this source test environment.
- [x] Ubuntu application upgrade and managed browser preference
  acceptance, 2026-12-26, [5659bf5](https://github.com/ezyhook/castom-firefox/commit/5659bf5cd59883992851b64f9659215609e5da0e).
  An initial preference-only check stopped because the laptop still
  had the earlier `d2e7efb` checkout and HTTP/3 was disabled; no
  network probes ran. The maintainer subsequently pulled the new
  revision, verified both profiles idle, completed the transactional
  upgrade with user data retained, and passed the read-only installation
  check. Controller revision `tun-managed-v1-udp-trial` remained
  active/enabled, pending transaction cleared, and both authorized
  sing-box digests and authorization digest were unchanged. All six
  compared installed application files matched their checkout sources.
  After invoking the profile editor, the generated `user.js` files
  showed HTTP/3 true for `udp-test`, false for `release-test`, and
  WebRTC false for both. The later terminal Ctrl+C interrupted the
  manager; the log does not show a save failure. Actual browser
  protocol negotiation and paired live network checks are still open.
- [x] Actual Firefox HTTP/3 web negotiation and paired live transport
  regression on Ubuntu, 2026-12-26, installed revision
  [5659bf5](https://github.com/ezyhook/castom-firefox/commit/5659bf5cd59883992851b64f9659215609e5da0e).
  The paired Cloudflare trace screenshot shows `http=http/3` in
  the UoT profile and `http=http/2` in the TCP-only control, with
  distinct IPv4 exits. The UoT profile's BrowserLeaks screenshot
  shows the same IPv4 as its H3 trace, a successful HTTP/2 /ip
  request, eleven Cloudflare DNS servers in one location, and no
  IPv6 or WebRTC addresses reported by that test. This establishes
  H3 negotiation and H2 coexistence, not forced fallback, proof of
  a particular upstream VPN, or all-traffic leak freedom. DNS
  operator evidence in this new browser screenshot covers the
  UoT profile; the earlier both-profile DNS observations and current
  paired protected DNS checks are recorded separately. No screenshots
  or raw IP addresses are published.
  `check_managed.py --check-udp-off` completed successfully: both
  protected DNS and matching SOCKS/TUN HTTPS, UoT STUN before and
  after the control samples, two explicit ECONNREFUSED results in
  the TCP-only control, retained independent namespaces/BPF hooks,
  and control HTTPS working. The original standalone sing-box
  H3 fetch remains unconfirmed. A fresh exact browser-to-Manager
  IPv4 comparison has not yet been supplied.
- [x] Controlled fallback source test
  [80a7f0c](https://github.com/ezyhook/castom-firefox/commit/80a7f0c0dd889493da7327d001346854eb8e7dec).
  Development-only namespace-pinned, additive policy routing test.
  Require the IPv4-only H3 opt-in target and the TCP-only control;
  verify managed preferences, unused priority, exact rule delta,
  explicit UDP/443 EACCES, another UDP port and TCP TUN route.
  Both paired network sessions must remain intact during the fault.
  A bounded operator browser observation compares a new HTTP/2 trace
  and browser IPv4 with its preceding H3 trace. Remove only the exact
  temporary rule in a finally block and verify original rules and
  paired network controls. If cleanup is unconfirmed, close the test
  profile and verify idle. No installed payload, BPF or host rule
  changes; no new dependencies. All 41 current suites completed
  with 384 passes and seven privileged skips (391 tests), including
  seven new source-only fallback tests. The live rule installation
  and actual browser fallback remain untested in this environment.
- [x] Ubuntu live selective QUIC-loss / HTTP/2 fallback acceptance,
  2026-12-26, checkout
  [8609bcd](https://github.com/ezyhook/castom-firefox/commit/8609bcd86cb38b4f263482f4c6d9f37f93271ced).
  With the installed H3 opt-in from `5659bf5`, both profiles passed
  protected DNS, matching SOCKS/TUN HTTPS, UoT STUN and separate
  namespace/BPF checks before loss. The target's IPv4 UDP/443
  connect returned explicit EACCES under the added rule; UDP/3478
  and the TCP TUN route remained available. Both protected profiles
  and UoT STUN passed again while the rule was applied. The operator
  entered `h2-match` for a fresh trace, reporting HTTP/2 and the
  same browser IPv4 as the preceding H3 trace. The script rechecked
  the selective denial, restored the exact original IPv4 rules,
  verified the UDP/443 route became available and repeated paired
  protected network checks successfully. No new application payload
  or host rules changed. H3 renegotiation after restoration is not
  yet evidenced by this log; the browser protocol observation and
  address comparison were operator-reported, not an automated trace
  parsing or comprehensive leak test.
- [x] Ubuntu live managed fail-closed and post-relaunch transport
  regression with the H3 opt-in enabled, 2026-12-26, checkout
  [8609bcd](https://github.com/ezyhook/castom-firefox/commit/8609bcd86cb38b4f263482f4c6d9f37f93271ced).
  The initial paired protected DNS, matching SOCKS/TUN HTTPS,
  STUN and separate namespace/BPF checks passed. Stopping only
  the UoT profile TUN unit caused all four network units to
  become inactive before the post-fault status RPC. The original
  Firefox remained active with loopback only; all six direct
  IPv4/IPv6 TCP/UDP probes were denied. The separate control
  retained BPF and protected DNS/HTTPS.
  A subsequent idle RPC returned `Service not confirmed inactive`
  for the browser unit; the log does not establish whether the
  browser was closed or restarting at that instant. This is a
  strict idle refusal, not independent evidence of a cleanup
  defect or successful cleanup. The maintainer manually relaunched
  the target and the recovery paired check passed protected
  DNS/HTTPS, two UoT STUN replies matching HTTPS and separate
  namespaces/BPF. Actual browser H3 before/after this fault,
  fresh browser request behavior during the outage, and old
  generation retirement are not established by the supplied
  network-probe log.
- [x] Ubuntu read-only previous-generation retirement check,
  2026-12-26, following the managed fault and manual relaunch above.
  The current marker identifies a different valid session generation.
  All five exact old services (DNS, host relay, namespace relay,
  TUN and browser) are inactive with MainPID 0 or collected;
  the new browser service is loaded, active and has a positive
  MainPID. The marker remained unchanged during inspection.
  This resolves the old-unit retirement question without another
  stop, does not independently reconstruct the earlier idle
  RPC timing, and does not establish a fresh browser H3 trace.
- [x] Actual Firefox H3 after managed TUN fault/relaunch, Ubuntu,
  2026-12-26. The maintainer verified the restored browser at
  Cloudflare's DNS trace endpoint: `http=http/3`, same external
  IPv4 as the earlier H3 screenshot. No raw address or screenshot
  is published. Previous paired H2 control, protected DNS/HTTPS, STUN
  and UDP-off results remain recorded above; the new screenshot
  covers only the UoT browser, not a simultaneous new H2 trace.
- [ ] Include fresh browser request denial during full TUN outage
  and contemporaneous H2 control in exact-artifact acceptance.
  Keep HTTP/3 off on ordinary profiles and WebRTC disabled.
- [ ] Independent ICE/STUN/TURN/WebRTC and media permission design,
  privacy review and acceptance. Keep disabled until those gates pass.

## Stage 6 — Release and platform acceptance

### Initial release qualification review — 2026-12-26

- Baseline [a9639fe](https://github.com/ezyhook/castom-firefox/commit/a9639fec8448d3a3ed933a021fccfb62d191522b)
  is 70 commits ahead of the published RC4 tag, with 70 changed files
  (41 additions and no deletions). A separate local source snapshot
  was reconstructed and every tracked blob checked against the baseline
  GitHub tree; the existing working directory was not overwritten.
- [x] Diagnose the blocking [CI run](https://github.com/ezyhook/castom-firefox/actions/runs/52002947789):
  legacy job passed; current job and root simulations failed to import
  `test_runtime_update.py` with `SyntaxError: too many statically nested
  blocks`; the artifact job was skipped. The fixture now uses
  ExitStack to enter the unchanged mocks and release them in reverse
  order. The 19 targeted tests compile and run (16 passed, three
  root-only skips on an unprivileged source host). Root CI remains required.
- [x] Expand stable acceptance from the original 10 scenarios to 17:
  audio permissions, safe network defaults, managed TUN, UoT isolation,
  UDP destination policy, HTTP/3 fallback/recovery and UoT component
  update. A missing or unverified new scenario must reject stable
  qualification. The development probes remain excluded from the archive;
  run exact-source helpers against the matching installed artifact.
  These gates do not change runtime code or enable any feature.
- [x] Local current-suite regression: 41 suites, 392 tests, 385 passed,
  seven privileged skips and zero failures (Python 3.12.16).
  The full 50-suite run had one failed legacy suite,
  `test_flatpak_migration.py`, because `/usr/bin/rsync` is absent;
  do not count its ten failures/errors as passes. The baseline CI legacy
  job with its dependencies installed passed. Root CI and updated
  all-suite CI are still required; no privileged simulation was
  executed on the local unprivileged source host.
- [x] Preliminary local source/package integrity and reproducibility:
  source path, payload/original manifest and controller source pins
  passed; two archive builds from the same clean local source commit verified extraction/staging
  and byte equality, with 109 regular files and no experiments,
  test suites, fixtures or live profile data. This is a local
  reconstruction check, not a published candidate or the exact
  GitHub artifact. CI must qualify the final branch commit.
- [x] Complete CI on [332d8b0](https://github.com/ezyhook/castom-firefox/commit/332d8b05999d31e8654c5a3b08dabe13bd80073a),
  [run 52003554553](https://github.com/ezyhook/castom-firefox/actions/runs/52003554553):
  current 41/41 suites, legacy 9/9 suites and all seven reviewed root
  simulations passed. The artifact job also passed source review,
  extraction and payload preparation. Its 109-file candidate archive
  SHA-256 `d26a32789a8b86979f66e6a839d1a02f2211ce1b3dd65de150544ca25b47173b`
  exactly matches both local repeat builds from the identical source
  tree. The CI receipt reports desktop acceptance not-attested;
  no release or tag was published. Subsequent documentation changes
  change shipped archive bytes and require a new artifact receipt.
- [x] Correct README architecture and the threat model to describe both
  actual network modes, the separate namespace-local worker capability,
  fixed TCP host gateway, optional IPv4 UDP encapsulation and bounded
  verification claims. SOCKS/UDP/HTTP3 defaults and runtime controls
  remain unchanged.
- [ ] Verify updated CI, inspect the final package inventory and
  complete production security review; source checks do not substitute
  for real desktop acceptance.

### Production lifecycle and RPC audit — 2026-12-27

Baseline [aaab2b4](https://github.com/ezyhook/castom-firefox/commit/aaab2b47c517016add53f6a7ea47e3429d55e43a)
passed all four jobs in [run 52003764460](https://github.com/ezyhook/castom-firefox/actions/runs/52003764460).
The following production defects were addressed in a separate verified source
tree, without changing application payload, the sing-box binaries, BPF program,
UDP destination policies or browser defaults.

- [x] Start the protected session transaction before namespace creation and
  topology checks. Record the identity of a newly created TUN namespace before
  later fallible operations; retain an ambiguous marker instead of deleting a
  namespace by name alone. Remove the disposable trial's redundant name-only
  cleanup. Test early failure, unknown existing topology and ambiguous identity.
- [x] Handle systemd-run errors/timeouts after the browser launch has been
  issued, including when systemd has already created the unit. Scope cleanup to
  the previously absent generation; preserve strict idle and orphan checks.
  Report the original startup error alongside incomplete cleanup.
- [x] Reserve managed gateway and loopback upstream ports in both directions
  until session cleanup, even when a listener has stopped. Shared upstreams
  and equal ports at unrelated remote addresses remain permitted.
- [x] Bound a complete RPC receive and response write, reject duplicate JSON
  fields and non-JSON constants, and escape invalid Unicode in error responses.
  The input deadline does not bound valid controller operations.
- [x] Pin the lifecycle-audit controller revision and retain exact historical
  authorization for the preceding UDP-trial revision. Exercise a controller-only
  upgrade with current application payload and verify preserved user data,
  component digests and enabled/active state.
- [x] Local current-suite regression: 41 suites, 400 tests, 393 passed,
  seven root-only skips and zero failures. Source/package pin review passed.
  Root simulations and full legacy CI are required on the exact new commit;
  the local source host is unprivileged and lacks rsync.
- [x] Exact-commit CI for [18a1994](https://github.com/ezyhook/castom-firefox/commit/18a1994b9326a5217cd43e2bfe21de2b0695a694)
  passed all four jobs in [run 52093204688](https://github.com/ezyhook/castom-firefox/actions/runs/52093204688).
  The 109-file candidate archive SHA-256
  `1da99ab527c1a83d4376c9ccd7ccb089338c8e5641ddc82353ad7239baed39d9`
  matched both local repeat builds; the extracted fresh-install plan passed.
- [x] Ubuntu/GNOME focused on-host lifecycle acceptance, 2026-12-27,
  checkout 18a1994. Initial idle refusal occurred before upgrade and was
  resolved by a subsequent ordinary idle check, without evidence of a manual
  resource deletion. The following upgrade committed the lifecycle-audit
  authorization with active/enabled true and pending null. Installation
  checks and exact protected daemon comparison passed; sing-box 1.14.9 and
  its authorized active/previous digest pair were retained. Closing only the
  UoT browser removed its namespace/session/BPF resources while the separate
  control remained active. Relaunch used a new generation. The final paired
  DNS/HTTPS, STUN before/after, two explicit TCP-only UDP rejections and
  distinct namespace/BPF checks all passed. This is checkout regression
  evidence, not acceptance of an extracted release archive.

### Production storage and credential audit — 2026-12-27

- [x] Sync the proxy catalogue directory after atomic replacement and before
  retiring the old Keyring secret. A pre-publication failure removes only the
  fresh secret; a post-replacement sync failure preserves both references and
  reports uncertain durability. Reject a shared secret ID across entries,
  including when validating a combined restored catalogue. No real credentials
  were accessed in source tests.
- [x] Reject archive hierarchies where a file is also an ancestor, regardless
  of member order or selected extraction scope. Reject duplicate manifest
  fields, a non-object manifest, non-regular file members and nonempty
  directory members. Valid implicit directories and existing wire layouts
  remain supported.
- [x] Use the common verified managed-file checks in portable import, including
  both old and current interrupted-edit markers, even dangling symlinks.
- [x] Validate actual opened profile lock file type, UID, link count and
  writable permission bits. Read-only session inspection opens without
  following symlinks or blocking on a FIFO and reports unknown on unsafe
  state. Reject hard-linked catalogue files and lock files.
- [x] Preserve the complete preceding payload fingerprint in the manifest;
  only the five changed application files have new digests. The protected
  controller, BPF program, sing-box authorization, network policies and
  defaults are unchanged.
- [x] Local current-suite regression: 42 suites, 412 tests, 405 passed,
  seven root-only skips and zero failures, including twelve new storage
  integrity cases. The actual layout-2 encrypted snapshot regression and
  source/payload pin review passed. Source tests use only disposable files
  and a memory Keyring adapter; real Secret Service remains a host gate.
- [x] Exact-commit CI for [7dfe550](https://github.com/ezyhook/castom-firefox/commit/7dfe5500234a1bdca69bd6c5317acecec024bbd5):
  [run 52094833153](https://github.com/ezyhook/castom-firefox/actions/runs/52094833153)
  passed all 42 current suites, nine legacy suites, seven reviewed root
  simulations and artifact verification. The 109-file archive SHA-256
  `952df6577a210eff00cf82bd11192999eda0d6a8ddb8d39d963c061c79637185`
  matched the reproducible local builds. No desktop acceptance was attested.

### Installer, profile lifecycle and GTK Manager audit — 2026-12-27

- [x] Share and validate a nonblocking XDG integration lock across sync and
  uninstall. Read actual regular entry descriptors without following symlinks,
  rejecting FIFO/hardlink/unsafe modes. Propagate owned-launcher deletion and
  filesystem sync failures; retain unrelated launchers and layout-2 icons.
  Automatic Manager refresh checks installed ownership inside the lock, so it
  cannot recreate entries after deactivation.
- [x] Independently verify expected and stale launchers after synchronization,
  their absence after uninstall and on disabled-controller checks. Refuse
  manual launcher publication for a deactivated layout-2 controller; report
  an incomplete desktop phase honestly and allow retry of deactivate/reactivate.
  Verify fresh activation's launcher output and re-inspect existing
  installations inside the maintenance lock. Support a legitimate XDG parent
  alias without following a launcher symlink.
- [x] Harden the installer maintenance lock against hardlinks, invalid runtime
  directories and replaced lock inodes. Use atomic Linux RENAME_NOREPLACE
  for profile creation, archive, restoration and deletion staging, rather than
  relying on a check followed by a potentially replacing directory rename.
- [x] Retain the application update journal on a failed post-commit desktop
  operation, and on recovery use the verified current controller state rather
  than recreate launchers from stale pre-update intent. Verify desktop
  consistency when no interrupted update journal exists.
- [x] Replace the Manager's fixed eight-second startup transition with
  operation-owned state until the controller confirms the browser is running
  or the worker completes. Ignore stale callbacks when a newer operation is
  pending, disable duplicate actions and allow Stop after an active browser is
  confirmed even if the network is partial. Argument-construction errors
  follow the normal worker completion path. Tests exercise real temporary
  filesystem operations and a GTK adapter, not an actual GNOME display.
- [x] Preserve the complete preceding payload fingerprint; six app files
  changed. The protected controller, BPF program, sing-box authorization,
  defaults and network policies are unchanged.
- [x] Local current-suite regression: 43 suites, 428 tests, 421 passed,
  seven root-only skips, zero failures. Sixteen additional regressions cover
  desktop locking and failure reporting, atomic directory publication,
  installer locking, public deactivation/desktop checks, recovery and GTK
  transition ownership. Source/payload review passed.
- [x] Initial exact-commit CI for
  [05c0fcf](https://github.com/ezyhook/castom-firefox/commit/05c0fcfa8a75eb81de1d6d315f08d2b63ef7e4ef),
  [run 52095981902](https://github.com/ezyhook/castom-firefox/actions/runs/52095981902):
  current and root simulation jobs passed; one legacy suite failed because
  O_NOFOLLOW returned ELOOP rather than the established ValueError for an
  unsafe symlink. Artifact job was skipped. Translate only ELOOP into that
  diagnostic while retaining O_NOFOLLOW and the underlying no-access behavior.
  Both sync and uninstall now have an explicit regression for this contract.
  All 14 historical DesktopTests and 14 lifecycle integrity tests passed
  locally. The subsequent complete current run passed 43 suites, 429 tests,
  422 passed, seven root-only skips; local legacy 8/9 suites passed, with
  the remaining Flatpak migration suite requiring unavailable rsync
  (the historical desktop suite passed). The intermediate full payload
  fingerprint is retained too.
- [ ] Verify exact-commit CI and the reproducible candidate package. Fold
  actual Secret Service, encrypted backup/transfer, launcher, installer and
  Manager acceptance into one exact-artifact host cycle instead of repeated
  intermediate upgrades.

- [ ] Review the final change set and security boundary; run all source tests,
  review skips, source integrity, dependency and licence checks.
- [ ] Build a candidate from a clean commit, verify the package allowlist and
  deterministic archive/checksums. Do not overwrite the published RC4 release.
- [ ] Complete [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md) and the additional
  TUN/UDP cases on the exact candidate archive on Ubuntu/GNOME/Wayland.
- [ ] Repeat the relevant checks on Arch/Hyprland/Wayland before declaring it
  supported; otherwise clearly keep Arch experimental.
- [ ] Confirm documentation, default permissions/modes and update/rollback
  behavior match the accepted implementation; record deferred features.
- [ ] Follow [RELEASE-CHECKLIST.md](RELEASE-CHECKLIST.md), attach the exact
  acceptance record and verify release notes/tag/checksums before publication.

A candidate stays a pre-release if any required release gate is missing.
A verified Ubuntu development checkout is not an accepted release artifact.

## Acceptance

- Compare namespace identity, exact interfaces, addresses, routes, privileges
  and BPF attachments; compare host route/firewall/DNS state before and after.
- On a controlled external receiver, test IPv4 and IPv6 TCP, DNS, UDP and
  gateway shutdown. A successful sendto into a TUN device is not proof of
  internet connectivity. Observe packet delivery and host egress directly.
- Verify proxy loss, DoH loss, tunnel loss, relay loss and stale session
  cleanup. Ensure no direct fallback or accidental use of the normal Firefox.
- Test profile separation, reboot, update/rollback, backup/restore and
  desktop launch on Ubuntu/GNOME and Arch/Hyprland. Record exact commit and
  evidence instead of treating mocked tests as live acceptance.
