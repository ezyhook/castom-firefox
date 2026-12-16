# Stage 2A: disposable TUN experiment

This is development-only, not an installed browser mode. It intentionally
leaves the current host sing-box gateway, BPF rules and both managed relays
unchanged. A second managed-binary instance converts packets in a disposable
namespace to TCP SOCKS connections to the existing protected host gateway.
No new sing-box download or package upgrade is required.

Run the pure checks first:

```sh
python3 -B test_tun_policy.py
```

On an Ubuntu or Arch test desktop, review `live_probe.py`, then leave a
working RC4 profile open. Run from the source checkout as the desktop user:

```sh
python3 -B experiments/tun/live_probe.py \
    --project "$HOME/main/castom_firefox/rc4" --profile release-test
```

The test explicitly requests sudo. It uses a randomly named namespace and
temporary systemd services (maximum lifetime 180 seconds). It verifies
controller identity, BPF status, the protected sing-box hash and the existing
managed relay socket before creating anything. A second socat reaches that
single fixed Unix socket; the TUN worker can connect only to loopback.
Neither worker runs as root. The experimental TUN worker receives
CAP_NET_ADMIN in the disposable network namespace, with no CAP_SYS_ADMIN,
restricted address families and namespace creation disabled. This temporary
unit is not a production security boundary and needs review before
integrating with the controller; it does not yet have the full production
gateway's filesystem and alternate-mount checks.

The test checks:

- A normal SOCKS HTTPS request through the selected existing gateway.
- Exactly lo + tun0, explicit addresses and default routes via tun0 only.
- Require actual protected DNS + certificate-validated transparent HTTPS
  readiness with the same exit IP as the SOCKS control. At most four bounded
  attempts tolerate the asynchronous route-monitor startup reset; exit-IP
  mismatch or an exited worker is an immediate failure. Revalidate topology
  and worker identity before and after the exchange. No journal parsing
  authorizes readiness.
- UDP port 53 intercepted and resolved through the selected DoH endpoint.
- Matched numeric-destination HTTPS controls: SOCKS5 with local address
  mapping and transparent TUN without a proxy option. Both preserve the same
  URL/TLS hostname and normal certificate validation; no host DNS lookup.
- Comparison of all three proxy exit IPs (no exit IP is printed); rotating
  proxies may fail. The public test server address is printed separately.
- Stop only the disposable relay while tun0 remains up; require the
  same numeric HTTPS request to fail before TLS completion or HTTP response.
  Restore the disposable relay under a new unit name and verify recovery.
- Rejection of direct IPv4/IPv6 TCP and UDP after the test tunnel is stopped,
  even if the HTTPS comparison fails.
- On a failed readiness, comparison or relay fault test, recent journals of the disposable workers are
  printed before cleanup; existing gateway journals and credentials are
  not read. A failed comparison remains a failed test.
- Removal of the temporary workers and the disposable namespace. Existing
  Firefox and its managed gateway remain running.

This does not test Firefox in TUN mode yet, native system DNS integration,
actual IPv6 forwarding, packet capture, or reception of non-DNS UDP on an
external test receiver. Non-DNS UDP is rejected by policy and the only
outbound is TCP SOCKS; external UDP acceptance remains a separate test.
Do not infer absence of all leaks from a successful probe.

The namespace name is printed before any changes. If cleanup is interrupted
and the namespace is still listed, inspect the exact printed name with
`ip netns list`, `sudo ip netns pids NAME` and the journals of
`NAME-worker.service` / `NAME-relay.service` / `NAME-relay-recovery.service`.
Stop only these exact temporary units, confirm no processes remain, then delete only that
disposable namespace. Never delete a managed browser namespace.
