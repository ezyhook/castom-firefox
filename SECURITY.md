# Security policy

This project is a release candidate, not an independently audited security product.
Report suspected vulnerabilities privately to the repository maintainer using GitHub
private vulnerability reporting if enabled. If it is unavailable, open an issue
requesting a private contact channel without including exploit or personal data.
Do not attach browser profiles, cookies, credentials, proxy catalogs, backups,
private IP addresses or unredacted logs to public issues.

## Threat model

Managed Firefox instances inherit per-profile network namespaces and a
restricted Flatpak sandbox. The default SOCKS namespace exposes only loopback;
explicit TUN mode exposes only loopback and a verified tun0 path. Neither
mode adds a physical interface, host bridge, veth or direct upstream route
to the namespace. The TUN worker has a separate DynamicUser and scoped
CAP_NET_ADMIN inside that namespace, not in the host network. Firefox does
not receive the TUN device, gateway credentials or worker privileges.

The host gateway uses its own DynamicUser, restricted credential files,
systemd restrictions and cgroup BPF filters limiting it to the selected
TCP upstream. Optional IPv4 UoT v2 encapsulates allowed UDP within that
TCP path. UDP is off by default; local, reviewed special-purpose and
multicast destinations, IPv6 UDP and disallowed resolver ports are
rejected by the configured policy, with port 53 DNS interception in
TUN and an additional namespace-local link-local UDP guard in UoT mode.
HTTP/3 is a separate explicit opt-in; WebRTC remains disabled.
The startup proof checks protected DNS/HTTPS, and two matching STUN
replies for UoT. It is not proof of continuous upstream liveness,
a specific upstream outbound interface or absence of all leaks.

If a gateway, relay or TUN worker cannot be verified, that profile's network
services are stopped. Periodic verification is cooperative, not a hard real-time
watchdog. These measures are intended to contain managed browser traffic and reduce
access to host data. They are not protection against a compromised kernel, root,
compositor, trusted upstream proxy, or arbitrary malicious processes running as the
owner. They do not promise anonymity or resistance to browser fingerprinting.
The current /mnt/home rule protects that specific alternate mount when present;
other aliases or mounts require review. The proxy server can observe traffic metadata;
plain HTTP/SOCKS5 proxy authentication does not encrypt credentials on its own.

## Optional audio (development branch)

Audio access is disabled unless explicitly selected per profile. Enabling
Flatpak's PulseAudio permission exposes a host audio service and can permit
sound recording as well as playback. It is not a playback-only sandbox:
the audio server, its modules and its access-control configuration must be
trusted. Browser microphone permissions are not an OS-level recording boundary.
The network namespace, upstream endpoint filters and bus restrictions are
unchanged. Do not enable this permission in profiles that require strict
separation from host audio. The project does not independently audit the
desktop audio server.

## Release verification

Use trusted upstream packages, verify downloaded release checksums independently,
read privileged installer code before executing it, and do not disable AppArmor or
weaken kernel restrictions. A checksum alone does not establish publisher identity.


## LibreWolf graphical runtime (6.1 candidate)

The optional LibreWolf launcher uses a generation-scoped private D-Bus daemon
and the distribution Flatpak Portal inside the managed NetNS. There are no
desktop services or activation directories. Only Spawn, SpawnSignal and
read-only interface discovery are allowed. A startup denial challenge must
prove the portal uses the exact-argv guard. The guard permits only the reviewed
Glycin image-rs and SVG loader invocations, validates their connected Unix
socket descriptor, pins the selected app/runtime commits and runs them as
offline sandboxed children of the private installation. No host portal,
unsandboxed loader fallback, desktop bus or direct network route is permitted.
Systemd removes the generation runtime directory even on forced termination.
These changes are source-tested; actual managed desktop acceptance is pending.
