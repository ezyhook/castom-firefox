# Stage 2A: disposable TUN experiment

This is development-only, not an installed browser mode. It intentionally
leaves the current host sing-box gateway, BPF rules and both managed relays
unchanged. A second managed-binary instance converts packets in a disposable
namespace to TCP SOCKS connections to the existing protected host gateway.
No new sing-box download or package upgrade is required.

Run the pure checks first:

```sh
python3 -B -m tests.network.test_tun_policy
```

On an Ubuntu or Arch test desktop, review `live_probe.py`, then leave a
working RC4 profile open. Run from the source checkout as the desktop user:

```sh
python3 -B experiments/tun/live_probe.py \
    --project "$HOME/main/castom_firefox/rc4" --profile release-test
```

The test explicitly requests sudo. It uses a randomly named namespace and
temporary systemd services (maximum lifetime 180 seconds; 300 seconds for
network workers in browser or hardened-worker mode). It verifies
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

## Stage 2C: temporary Firefox window

After successful Stage 2B, run the same probe with `--browser`:

```sh
python3 -B experiments/tun/live_probe.py \
    --project "$HOME/main/castom_firefox/rc4" --profile release-test --browser
```

Leave the original managed profile running. This mode skips repeated relay
fault injection after the numeric controls and opens the installed private
Flatpak Firefox with a new temporary HOME under project `data/cache/`.
It copies only locale, language, timezone and the selected DNS/IP policy,
not browser data, credentials or SOCKS preferences. It uses no browser
proxy, TRR-only with the chosen DoH URL and numeric bootstrap address, and
keeps QUIC and WebRTC disabled. Native DNS integration remains separate;
the transparent TUN intercept policy is unchanged. The browser does not
get the TUN device or network administration capability.

The temporary window opens the public IP test page. Compare the IP with
the original managed browser, open a fresh HTTPS page, and close only the
temporary window within two minutes. Process and sandbox preflight checks
are automated; visual webpage/IP acceptance is manual. No exit IP is
printed by the script. Add `--browser-audio` only if you explicitly want
host audio permission (including potential recording). Audio is off by
default. The transient browser unit is stopped before network teardown;
the temporary HOME is removed only after namespace processes are gone.
If cleanup fails, the printed temporary HOME is retained for inspection.

## Stage 2D.3: independently confined TUN worker

Run the pure checks, then leave the existing RC4 profile running:

```sh
python3 -B -m tests.network.test_tun_worker
python3 -B experiments/tun/live_probe.py \
    --project "$HOME/main/castom_firefox/rc4" --profile release-test --hardened-worker
```

This opt-in experiment runs the TUN worker under its own transient
systemd UID/GID rather than the desktop account. It uses private PID,
mount and device namespaces, a single TUN device bind, CAP_NET_ADMIN,
a root-owned temporary config in `/run/NAME/tun.json`, and the same
loopback-only TCP egress policy. It verifies the actual process, capabilities,
namespace identities, credential hash, cgroup and attached systemd IP
and device filters. The gateway's exact current unit is resolved using the
root-owned session generation marker (fixed-name compatibility only when
the marker is absent). Its live UID, cgroup, private PID and home settings
are checked before reusing its verified mask plan. The worker's visible
paths must no longer expose the same inodes. All checks fail closed; there is no fallback to the older
same-UID worker. The existing gateway remains unchanged.

This is a live compatibility and isolation experiment, not yet a trusted
controller implementation or an exhaustive mount-alias audit. The
root-trusted implementation must build its own configuration and verify
mount aliases and unit ownership throughout the managed session. The
disposable worker has a 300-second maximum lifetime, and the probe
removes its temporary root configuration after verified unit and namespace
cleanup. If cleanup is interrupted, inspect the printed namespace and its
exact `/run/NAME` directory; never remove a managed runtime directory.

This does not test native system DNS integration, actual IPv6 forwarding,
packet capture, or reception of non-DNS UDP on an external test receiver.
Non-DNS UDP is rejected by policy and the only outbound is TCP SOCKS;
external UDP acceptance remains a separate test.
Do not infer absence of all leaks from a successful probe.


The namespace name is printed before any changes. If cleanup is interrupted
and the namespace is still listed, inspect the exact printed name with
`ip netns list`, `sudo ip netns pids NAME` and the journals of
`NAME-worker.service` / `NAME-relay.service` / `NAME-relay-recovery.service` /
`NAME-browser.service`. Stop only these exact temporary units, confirm no processes remain, then delete only that
disposable namespace. Never delete a managed browser namespace.
