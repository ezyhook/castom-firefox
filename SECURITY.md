# Security policy

This project is a release candidate, not an independently audited security product.
Report suspected vulnerabilities privately to the repository maintainer using GitHub
private vulnerability reporting if enabled. If it is unavailable, open an issue
requesting a private contact channel without including exploit or personal data.
Do not attach browser profiles, cookies, credentials, proxy catalogs, backups,
private IP addresses or unredacted logs to public issues.

## Threat model

Managed Firefox instances inherit loopback-only network namespaces and a restricted
Flatpak sandbox. The gateway uses a separate DynamicUser, systemd restrictions,
credential files and cgroup BPF filters. If a gateway cannot be verified, its network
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
