# Transparent network development

The `develop/tun-network` branch starts from the published `v6.0-rc4` tag
(`8ffd513a1ec5800d849d83fea51b7d380fa15d5b`). Keep that release unchanged.
Do not declare a new stable release before desktop acceptance. The reference
design is Castom Apps 0.2.0: an isolated loopback + TUN namespace and a
fixed-endpoint host relay. Its current UDP policy rejects non-DNS UDP.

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
The TUN TCP/DoH policy and host BPF remain unchanged. Actual browser
acceptance, native resolver integration for other applications, controller
integration, external UDP delivery and Arch acceptance remain separate gates.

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

## Stage 3 — Endpoint relay simplification

Evaluate descriptor passing against current Unix-socket relays. Keep host
endpoint enforcement in the kernel; do not replace eBPF with a Python-only
destination check. Test listener ownership, descriptor lifetime, peer
credentials, fixed destination, concurrent profiles, cleanup and failure of
each relay. Do not assume a performance gain without measurement.

## Stage 4 — Optional UDP

Standard SOCKS5 UDP ASSOCIATE may negotiate a different UDP endpoint; a TCP
byte relay cannot carry its datagrams. Require an authenticated and explicitly
authorized endpoint with fail-closed enforcement, or a negotiated compatible
UDP-over-TCP transport. Do not broadly allow UDP on the host. A UoT peer must
support the same protocol; ordinary HTTP(S) CONNECT remains TCP-only.

Keep UDP opt-in and perform real capability and data-path tests. Reject
unsupported combinations in the manager before launch. New protocol, endpoint
and lifecycle rules require a separate security review.

## Stage 5 — QUIC and WebRTC

Only consider enablement with a validated UDP path. Test HTTP/3 separately
from HTTP/2 fallback and STUN/TURN/WebRTC using controlled endpoints. Review
ICE candidates, local address disclosure and real exit IP. Microphone and
camera require separate review; audio permission does not imply consent to
recording at a website.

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
