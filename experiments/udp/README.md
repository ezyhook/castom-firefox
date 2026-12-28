# Stage 4A — UDP over TCP transport laboratory

**Development-only; not a browser mode and not shipped in the release archive.**
The existing managed TCP TUN, SOCKS, audio, DNS and host BPF policies are not
changed. The experiment uses the current root-protected sing-box executable
only after checking its owner, mode and hash against the installed controller.

The selected transport is sing-box's [UDP over TCP version 2](
https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/), a protocol
that requires compatible peers. It is not standard SOCKS5 UDP ASSOCIATE.
The present relay is a byte stream; the host gateway's cgroup filters allow
only TCP to the selected upstream IPv4 address and port and deny every UDP
connect/sendmsg. Do not remove those filters to make UDP work. Native SOCKS5
UDP ASSOCIATE with a separately negotiated UDP relay remains a distinct design
and is not enabled by this experiment. HTTP CONNECT alone is TCP-only.

## Topology

```text
client namespace (lo + tun0)
  unprivileged datagram probe -> sing-box TUN -> SOCKS UoT v2
  -> loopback TCP -> fixed Unix socket relay
gateway namespace (lo only)
  sing-box SOCKS inbound -> SOCKS UoT v2 outbound
  -> loopback TCP -> fixed Unix socket relay
receiver namespace (lo only)
  sing-box SOCKS inbound -> direct UDP to isolated echo server
```

All three namespaces are disposable; there are no veth, physical links, host
forwarding or host default routes. Only the client has default routes (via
tun0). Only the receiver can send actual UDP to the two fixed laboratory
addresses: IPv4 benchmark space and IPv6 documentation space, both assigned
to its own loopback. Every sing-box route explicitly allows only UDP to the
fixed receiver addresses and port, then rejects everything else. The client
and gateway each use a loopback TCP-only UoT peer. The two relay pairs are
fixed Unix stream sockets in a disposable directory, not arbitrary host
destination relays.

The probe uses transient systemd services in the exact isolated namespaces,
limits worker lifetime, drops capabilities except namespace-local CAP_NET_ADMIN
on the TUN worker, applies loopback IP restrictions on the two intermediate
roles, and verifies the actual worker UID, capability set and namespace.
These are disposable lab constraints; the experiment does not claim
production-equivalent dynamic UID/mount-alias audits or authenticated
external upstream support. No browser profile or its credentials are read.

## Run on a test desktop

Use the installed development controller from the TCP stage, do not update
sing-box concurrently, and run as the normal desktop user:

```sh
python3 -B -m tests.network.test_udp_lab
sudo -v
python3 -B experiments/udp/live_uot_lab.py \
    --project "$HOME/main/castom_firefox/rc4"
```

The test checks the actual parser with the trusted installed sing-box, both
receiver ports locally, exact namespace interfaces/routes, two distinct
nonce datagrams (including a larger datagram) per address through both UoT
hops, rejection at a deliberately listening wrong port, UDP loss while the
upstream TCP bridge is stopped (with the receiver still responding locally),
recovery with a fresh bridge, and rejection without TUN. It removes its
own workers, namespaces and credentials. It does not install or upgrade the
application. Ordinary profiles may remain open.

An interrupted or failed test prints the exact random prefix `cf-udp-...`
and only the disposable worker journals. If cleanup is incomplete, inspect
the printed names; do not delete any managed `castom-firefox4-*` namespace
or controller runtime. Every lab unit has a bounded runtime; an orphaned
namespace/directory still requires explicit inspection and cleanup.

A successful lab round trip is evidence of actual UDP delivery through two
UoT encapsulation hops, not proof that the user's upstream SOCKS5 server
supports UoT or that real Internet UDP is usable. Before integrating this
policy in the trusted controller, test the explicitly selected compatible
upstream and external controlled datagram receiver without relaxing host
BPF. General UDP, native UDP ASSOCIATE, QUIC/HTTP3 and WebRTC remain disabled.

## Stage 4B.1: optional native SOCKS5 tail

The first UoT-only lab passed on Ubuntu at revision
`2c8cb23469c039f39177a36c3019abcb8c373be6`. The user subsequently identified
the existing upstream as wireproxy-awg; its exact build and UoT/native UDP
support are not yet established. Do not send UDP ASSOCIATE to the user's
actual upstream until its UDP listener confinement is reviewed (see the
[upstream dependency report](https://github.com/windtf/wireproxy/issues/199)).

The new lab option adds one controlled native SOCKS5 server inside the
existing disposable receiver namespace. The original receiver becomes a
loopback-only UoT-to-native SOCKS5 adapter. The added server alone reaches
the two isolated echo destinations. It also exercises stopping and restarting
that native peer, without changing either cross-namespace UoT relay.

```sh
python3 -B -m tests.network.test_udp_lab
sudo -v
python3 -B experiments/udp/live_uot_lab.py \
    --project "$HOME/main/castom_firefox/rc4" --native-tail \
    --profile release-test
```

The optional profile guard requires the existing managed TUN profile's five
services to be active before and after the test with unchanged gateway and
worker UIDs. Omit the option if all managed profiles are intentionally closed.
The first lab did not inspect concurrent managed profile state. No native
SOCKS5 association is made to any host listener by this new test; the local
native proxy and actual UDP sockets are confined to the same disposable
receiver namespace. A successful lab is not authorization for a host-side
adapter or evidence of external Internet UDP through wireproxy.

## Stage 4B.2a: first real upstream capability check

The operator identified a candidate sing-box SOCKS5 listener on local port
1099. Do not select the managed gateway's separate listener. Check that the
selected listener uses the intended protected outbound rather than a direct
route. The actual outbound protocol is not inferred from the process name.

Before introducing a new host relay or modifying managed UDP policy, test
the upstream alone. No root privileges or profile changes are needed. The
test requires Linux x86_64, Python 3 and `libseccomp.so.2` (it refuses to
proceed if the filter fails). First obtain a TCP HTTPS exit IP through the
same listener, with normal HTTPS certificate verification. Then use only
the explicitly selected loopback TCP endpoint and UoT v2 CONNECT; no native
UDP ASSOCIATE, local DNS lookup, or direct Internet socket is used by the
STUN probe. After opening and checking its TCP peer, the probe installs a
seccomp filter that denies new sockets, connections and alternate socket
acquisition syscalls in the single-threaded process. It verifies both
IPv4 and IPv6 UDP socket creation are denied before any STUN exchange.

```sh
python3 -B -m tests.network.test_udp_upstream
PORT=1099
TCP_IP="$(curl -q --noproxy '' --socks5-hostname "127.0.0.1:$PORT" \
    --proto '=https' --fail --silent --show-error --max-time 20 \
    https://api.ipify.org/)"
python3 -I -B experiments/udp/probe_upstream.py \
    --port "$PORT" --expected-ip "$TCP_IP"
```

The public STUN service is [Cloudflare](https://developers.cloudflare.com/realtime/turn/)
(`stun.cloudflare.com:3478/udp`). The target name is transmitted inside
the UoT connected-mode header, not resolved locally by the probe. Two
separate [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489) binding
transactions require valid success messages and matching cryptographically
random transaction IDs, lengths and public XOR-MAPPED-ADDRESS attributes.
Both observed exit addresses must match the initial SOCKS HTTPS exit for
this acceptance gate. The test does not print IP addresses, use account
credentials, or start a public listener. The external service observes
the UDP exit address and STUN transactions. An IP mismatch requires
upstream routing review, not automatic fallback; some legitimate proxies
use different TCP and UDP exits. Matching exits are not proof that the
upstream itself does not use a direct route.

This is an upstream capability check, not a full TUN-to-Internet proof or a
general-purpose host sandbox. The existing managed gateway BPF remains
unchanged. The next step, only after this test succeeds, is the temporary
end-to-end TUN/UoT experiment with a separately verified fixed TCP upstream,
fault injection and cleanup. No production UDP permission is granted.

## Stage 4B.2b: end-to-end external UDP through TUN

The operator passed Stage 4B.2a on Ubuntu at `0247976`, using sing-box
loopback port 1099: all eight tests, two external STUN transactions, and
matching SOCKS HTTPS and STUN mapped IPs. The upstream's intended outbound
selection is still a separate operator verification.

Run the new disposable lab with the same listener (not the managed gateway)
and optionally an already active managed TUN profile. No application upgrade
is needed. The experiment requires the installed root-owned compiled BPF
filter and its recorded SHA-256, bpffs, bpftool, socat, systemd, and sudo.
It uses only a single public IPv4 STUN destination on UDP 3478, with the
numeric destination resolved by HTTPS DoH through the same selected SOCKS
listener. It verifies the exact destination by direct UoT before the test.
The first live attempt failed before allocating resources because the
JSON question check required an exact dictionary and trailing root dot.
The corrected parser compares canonical DNS names and exact A question
type, follows only a bounded unambiguous CNAME chain in the authenticated
HTTPS response, and rejects non-public or unrelated A addresses. It does
not fall back to host DNS.

```sh
python3 -B -m tests.network.test_external_uot_lab
sudo -v
python3 -B experiments/udp/live_external_uot_lab.py \
    --project "$HOME/main/castom_firefox/rc4" --port 1099 \
    --profile release-test
```

Topology:

```text
isolated client: lo + tun0 -> UoT v2 -> TCP/Unix relay
isolated gateway: lo only -> UoT v2 -> TCP/Unix relay
host: disposable unprivileged socat relay -> TCP 127.0.0.1:1099
selected sing-box -> intended outbound -> public UDP STUN service
```

The host relay loads the installed protected filter into a new random
disposable bpffs directory, freezes the endpoint map, and starts a
transient unit with all four exact BPF socket-address hooks plus systemd IP
filters. The unprivileged relay gate remains closed until the parent proves
the effective cgroup programs, endpoint map, process UID, network namespace
and zero capabilities. Before forwarding, the gate requires kernel EPERM
for wrong TCP destinations and IPv4/IPv6 UDP connect/sendmsg, and checks
the selected TCP port can be reached. The gate then execs a fixed Unix/TCP
socat; the same process and BPF identities are reverified. No managed
controller or BPF pins are used as temporary storage.

Two independent validated STUN datagrams must arrive through the real TUN
and both UoT hops, with mapped IP matching the SOCKS HTTPS exit. Stop only
the temporary host relay: the TUN probe must fail while a direct sealed UoT
control to the exact same numeric STUN service still succeeds. Start a fresh
temporary host relay and repeat the complete BPF gate and positive exchange.
Stop TUN and verify an immediate direct UDP route error. Stop all owned
units, remove the disposable namespaces, credentials and BPF pins, then
recheck the guarded original profile and protected binary hash. If cleanup
fails, retain remaining pins rather than deleting an unverified cgroup's
policy; inspect the exact printed lab prefix.

This is IPv4 external delivery and IPv4/IPv6 host UDP socket denial, not an
IPv6 external delivery test. Matching TCP/UDP egress is not proof of the
operator's upstream VPN route. It does not enable UDP, QUIC or WebRTC in
the installed browser, and is not shipped with the release.


**Ubuntu acceptance (2026-12-17, [560ebf0](https://github.com/ezyhook/castom-firefox/commit/560ebf08b7f95d85680b46afa5bd9b2494f18bad)):**
all ten tests and the live lab passed. Two real external IPv4 datagrams
matched the SOCKS HTTPS exit; the frozen BPF gate, host socket denial,
host relay fault and recovery, no TUN route, cleanup and original managed
profile/binary guard were verified. This closes the disposable external
IPv4 gate, not the managed UDP or upstream VPN selection gate. See the
[Stage 4C plan](../../TUN-ROADMAP.md#stage-4c--managed-optional-ipv4-udp-over-tcp-v2).

## Managed HTTP/3 transport check (Stage 5)

Once both managed Firefox profiles are active, leave their windows open
and close Manager. Run this checkout-only diagnostic as the desktop user
with a fresh sudo authorization. Both profiles must use the Cloudflare
DoH preset. No installer dependency or browser preference is changed.

```sh
sudo -v
python3 -I -B experiments/udp/check_quic.py \
    "$HOME/main/castom_firefox/rc4" udp-test release-test
```

The diagnostic enters each existing namespace, drops root privileges and
capabilities, verifies the namespace identity and checks for exactly
lo and tun0. Both session identities and BPF hooks must remain present.

By default, the diagnostic selects curl if its feature list includes
HTTP3. This path uses the numeric Cloudflare resolver address with TLS
hostname verification, no explicit proxy or host DNS lookup, and a
synthetic example.com DNS query. It requires HTTP/2 DoH on both profiles,
HTTP/3-only DoH twice on the UoT profile with a negative HTTP/3-only
request on the TCP-only profile in between, and another HTTP/2 reply
on the TCP-only profile. The curl-reported HTTP version, HTTP status
and matching DNS question/response are verified on positive requests.
`--engine curl` requires this path explicitly.

**Ubuntu curl compatibility:** if system curl lacks HTTP3 support, the
default selects the already authorized sing-box 1.14.8 or 1.14.9
QUIC build, not a downloaded replacement. It can also be selected
explicitly with `--engine sing-box`. Its SHA-256 must match the controller's
active authorization and its file must be root-owned and not writable
by group or others. The digest is checked again inside each HTTP/3
sample and after the paired run.

The [fetch command](https://github.com/SagerNet/sing-box/blob/v1.14.9/cmd/sing-box/cmd_tools_fetch.go)
and its [QUIC implementation](https://github.com/SagerNet/sing-box/blob/v1.14.9/cmd/sing-box/cmd_tools_fetch_http3.go)
are identical in the reviewed 1.14.8 and 1.14.9 sources. The
`http3://` scheme selects a separate HTTP/3-only client with UDP dialing
and normal TLS verification, rather than the HTTPS/TCP client. The
diagnostic invokes only the short-lived fetch command. A minimal
configuration received on stdin has no inbounds, no proxy, and a hosts
DNS transport that maps cloudflare-dns.com to 1.1.1.1 without network
DNS lookups. The trusted binary is never modified. The endpoint is
`/cdn-cgi/trace` rather than the DoH API because fetch does not expose
custom request headers or HTTP status metadata.

Require HTTP/2 trace responses with curl on both profiles, two actual
HTTP/3 trace responses with sing-box in the UoT profile, a bounded
negative HTTP/3 sample in the TCP-only profile between them, and a fresh
HTTP/2 control. Validate each trace's hostname, reported protocol,
HTTPS scheme and IPv4. Both UoT HTTP/3 exits must agree with the
initial HTTP/2 exit, and the TCP-only exit must remain stable.
Only an observed fetch dial attempt followed by a transport error or
the bounded timeout with no output qualifies as a negative sample.
Any successful fetch or response bytes on the TCP-only path fail;
TLS/configuration errors or an absent attempt are inconclusive.
A trace reply is transport evidence, not an HTTP/3 DoH reply or
independent HTTP status verification. No addresses or raw trace bodies
are printed.

[curl --http3-only](https://curl.se/docs/manpage.html#--http3-only)
does not fall back to HTTP/2. [Cloudflare DoH](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/)
supports HTTP/2 and HTTP/3. Engine selection occurs before network probes;
a failed curl HTTP/3 request never triggers an alternate transport or
HTTP/2 fallback. If neither reviewed engine is available or positive
controls fail, the result is inconclusive. No response within the
probe budget is only a bounded negative sample, not proof of explicit
rejection or absence of host leakage.

This is IPv4 QUIC transport acceptance, not Firefox HTTP/3 acceptance,
a general web or DNS-leak test, or a WebRTC test. It does not change
profile settings, install the candidate, stop services or enable
browser HTTP/3. Report the diagnostic summary without private addresses
or raw DNS data.

### DoH3 path comparison after an unconfirmed trace

Use this targeted diagnostic when the HTTP/3 trace does not receive a
confirmed response. Keep both profiles active with the same upstreams
and close Manager. No application upgrade is required.

```sh
sudo -v
python3 -I -B experiments/udp/check_quic_path.py \
    "$HOME/main/castom_firefox/rc4" udp-test release-test
```

It first checks current protected DNS/HTTPS, two small STUN datagrams
matching the UoT exit and the independent TCP-only HTTPS control. It then
uses the protected sing-box binary in the UoT namespace. The source of
[the H3 DNS transport](https://github.com/SagerNet/sing-box/blob/v1.14.9/dns/transport/quic/http3.go)
is identical for the reviewed 1.14.8 and 1.14.9 versions. It sets
QUIC InitialPacketSize to 1200, uses UDP with ALPN h3 and TLS certificate
verification, POSTs the DNS wire message and requires HTTP 200 before
decoding the DNS response.

The short-lived fetch command requests `https://api.ipify.org` using
ordinary HTTPS; its fresh DNS lookup is performed by the only DNS
transport in its stdin configuration, the H3 resolver at 1.1.1.1:443
with the selected TLS name and path. Caching is disabled. A successful
lookup log and public IPv4 HTTPS result matching the existing control
are required. The HTTPS fetch itself is not HTTP/3. No new listener or
persistent configuration is created.

The diagnostic first verifies the UDP route via tun0 and the MTU. If
the direct TUN DoH3 query is unconfirmed, it repeats the same pinned
resolver lookup using the existing local SOCKS5 UoT v2 relay
127.0.0.1:1080. The relay configuration uses only an explicit numeric
H3 destination and the known local TCP relay; it does not open a
native UDP association or contact the external proxy directly from
the host. The subsequent HTTPS fetch still uses the TUN. Check for the
exact UoT dial log as well as a successful DNS lookup. The comparison
is restricted to the UoT profile; never run it through the TCP-only
control's relay.

- Direct TUN succeeds: compare a direct H3-only DNS query in the
  TCP-only control and repeat the direct UoT lookup. Two valid DNS
  lookups must produce matching HTTPS IPv4; a successful DNS lookup
  or fetch response on the TCP-only control is a failure.
- Direct TUN unconfirmed and relay succeeds: the resolver is reachable
  by the relay path. Focus on the TUN path and differences in QUIC
  handling, rather than weakening the host BPF policy.
- Neither path confirms a DNS reply after an observed attempt: check
  the common gateway/upstream path, the external proxy's UDP/443 policy
  and resolver reachability. Small STUN success does not prove that
  larger QUIC datagrams or UDP/443 can pass. Neither silence nor the
  interface MTU alone identifies a specific drop or MTU defect.
- Missing lookup/dial evidence, TLS error or an unrelated tool error:
  keep the result inconclusive and diagnose the reported category.

Both session identities, BPF hooks and the protected binary digest
are rechecked even after an inconclusive path comparison. No raw
trace, DNS reply, IP address or upstream log is printed. The negative
sample establishes no confirmed H3 DNS answer under the probe budget,
not definitive absence of an HTTP/3 handshake, explicit rejection or
leak freedom. A successful DoH3 run remains distinct from the original
HTTP/3 trace and actual Firefox HTTP/3 acceptance.


## Experimental Firefox HTTP/3 acceptance (Stage 5)

The live paired DoH3 test passed with sing-box 1.14.9 at checkout
`d2e7efb`: two direct UoT DNS lookups, no confirmed DNS answer
in the intervening TCP-only sample, matching protected HTTPS,
unchanged namespaces, BPF hooks and protected binary. This is
evidence of QUIC transport to the pinned resolver, not actual
Firefox HTTP/3 or a successful web trace.

Close all managed browsers and Manager before upgrading the
development installation. From the development checkout:

```sh
(
    set -euo pipefail
    umask 077
    ROOT="$HOME/main/castom_firefox/rc4"
    git pull --ff-only origin develop/tun-network
    git ls-files -z | xargs -0 -r chmod go-w --
    "$ROOT/castom-firefox" idle udp-test
    "$ROOT/castom-firefox" idle release-test
    sudo -v
    bash install.sh --upgrade --project "$ROOT"
    bash install.sh --check --project "$ROOT"
)
```

Open Manager, edit the idle `udp-test` profile, leave its current
TUN/UoT v2, proxy and DNS settings selected, and opt into
**Allow HTTP/3 (experimental)**. Do not enable the option on
`release-test`; keep it in TCP-only TUN. Start both browsers.
WebRTC stays disabled. Do not edit about:config or user.js directly.

1. In each browser open https://www.cloudflare.com/cdn-cgi/trace
   and https://cloudflare-dns.com/cdn-cgi/trace. Reload after the
   initial request and inspect the `http=` line. The opt-in
   profile needs an actual `http=http/3` response; the TCP-only
   control must not negotiate HTTP/3. If necessary use the
   Firefox Network Monitor Protocol column for fresh successful
   requests to an H3-capable HTTPS endpoint. An Alt-Svc header
   alone is not confirmation.
2. Compare the IPv4 from https://api.ipify.org/ in each browser
   with that profile's fresh Manager network check. Verify the
   intended DNS operator in the browsers. Do not report raw IP
   addresses, trace bodies or credentials.
3. Close Manager, leave both browsers running and run:

```sh
sudo -v
python3 -I -B experiments/udp/check_managed.py \
    "$HOME/main/castom_firefox/rc4" udp-test release-test \
    --check-udp-off
```

The paired check verifies the existing protected transport and
explicit UDP-off rejection, not the Firefox HTTP/3 protocol.
A browser HTTP/2 response can be valid protected TCP browsing,
but is not an H3 pass or proof of a forced fallback scenario.
If the browser H3 test is unconfirmed, report the observed
protocol and disable the experimental opt-in after closing
that browser. IPv4-only mode can be tested separately if the
dual-stack browser selects an IPv6 destination; UDP remains
IPv4-only by design. Do not weaken the restrictions to pass a
probe. Controlled fallback, fail-closed tests with HTTP/3 enabled,
and full release acceptance remain separate gates.


## Controlled browser HTTP/2 fallback (Stage 5)

At installed development revision `5659bf5`, the maintainer observed
actual Firefox H3 in the UoT profile, H2 in the TCP-only control and a
successful BrowserLeaks H2 request with the same UoT browser IPv4 as
its H3 trace. The paired managed UDP-off check passed. A successful H2
request to a different website is not a forced fallback test.

Keep the existing opted-in IPv4-only `udp-test` and TCP-only
`release-test` browsers running, with Manager closed. Confirm a fresh
`http=http/3` trace at https://cloudflare.com/cdn-cgi/trace and note its
IPv4 locally. From the checkout, as the normal desktop user:

```sh
sudo -v
python3 -I -B experiments/udp/check_fallback.py \
    "$HOME/main/castom_firefox/rc4" udp-test release-test
```

The development-only test verifies managed preferences, independent
session identities and current protected transport. It refuses to run
if IPv4 rule priority 2 is occupied. It adds only the restrictive
`priority 2 ipproto udp dport 443 prohibit` rule in the original
UoT IPv4 namespace after checking the namespace identity inside each
privileged operation. The existing priority 1 link-local guard remains
unchanged. No host routing/firewall rules, controller, binary or
preferences are changed. The rule only runs in that namespace; other
UDP ports and TCP through tun0 remain available.

The script verifies the exact rule delta, no-datagram unprivileged
UDP connect refusal (EACCES) at port 443 but not 3478, and a TCP
route via tun0. Both managed profiles must pass protected DNS,
SOCKS/TUN HTTPS, UoT STUN and separate BPF/namespace checks during
the fault. Follow its prompt: open the new unique Cloudflare trace
URL in the UoT Firefox, and enter the actual observed result
(`h2-match` only if it reports HTTP/2 and the same IPv4 as the
immediately preceding H3 trace; `h2-mismatch`, `h3`,
`no-response` or `other` otherwise). The operator comparison is
manual; no IP address is entered or printed. The observation
window is 90 seconds; do not close or relaunch either profile
while the script is running.

The exactly matching temporary rule is removed in a finally block
after the observation, timeout, normal interrupt or probe failure.
The original rules, original namespaces/BPF and current protected
transport are then checked. If cleanup cannot be confirmed (including
SIGKILL or loss of sudo), close the affected test profile and verify
idle before relaunching it. Do not remove unrelated rules, weaken
security or change global settings. If H3 does not immediately resume
after restoration, close and relaunch only the UoT profile before
checking its H3 trace; browsers may retain a failed-path backoff.
A successful selective fallback is not the full fail-closed test:
use the existing managed fault harness separately with actual H3
confirmed.
