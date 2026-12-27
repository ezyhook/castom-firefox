# Protected RC4 runtime

The public RC4 installer prepares project-local artifacts and activates the
protected runtime. Source tests and temporary filesystem simulations exercise
its contracts; actual systemd/BPF/Polkit/Firefox acceptance is recorded separately
in [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md).

## Paths and authority

| Role | Persistent application input | Protected execution/state |
| --- | --- | --- |
| Controller sources | `data/system/controller/` | `/var/cache/castom-firefoxd/trusted/controller/` |
| Active and previous sing-box | `data/bin/<sha256>` | `/var/cache/castom-firefoxd/trusted/bin/` |
| Configuration | `data/config/controller.json` | `/var/cache/castom-firefoxd/trusted/controller.json` |
| Update candidate | `data/bin/<candidate-sha256>` | `/var/cache/castom-firefoxd/sing-box.candidate` |
| Source-update recovery | User source backup under `data/state/install/` | `/var/cache/castom-firefoxd/lifecycle.json` |
| Authorization | No user-writable authority | `/etc/systemd/system/castom-firefoxd.service` |
| Administrator policy | No user-writable authority | `/usr/share/polkit-1/actions/io.github.castomfirefox.admin.policy` |
| Sockets, locks, run markers | None | `/run/castom-firefoxd/` |
| BPF pins | None | `/sys/fs/bpf/castom_firefoxd/` |

The protected cache must be on an executable filesystem. `/run` is not used for
executables because it may be mounted `noexec`. Host integration paths are
necessary exceptions to the project-local user-data contract.

The root-owned unit contains exact desktop UID, physical project, controller
source hashes, configuration hash and approved active/previous binary hashes.
It embeds the reviewed bootstrap. Root does not import the user-side path module
or trust a mutable project `EnvironmentFile`. Root never writes into the user's
project. A source checkout still requires deliberate privileged execution to
install or update the system integration; review its changes before authorizing
that operation.

The bootstrap walks fixed source paths with directory descriptors and
`O_NOFOLLOW`, validates ownership/privacy, regular type, link count and size,
reads the pinned inode, and verifies metadata and SHA-256. It copies only
verified bytes into root-protected directories, compiles BPF there and publishes
a complete protected tree. Downloaded sing-box is not executed as root.
An exact cached tree can be reused after verification. Missing or modified
persistent inputs make startup fail closed.

## Application source updates

Supported cache-based historical authorizations are enumerated explicitly;
they are not inferred by replacing a single field in a future current revision.
The original noexec, Polkit and namespace-parser fixes can therefore be updated
as whole revisions.

| Root action | Contract |
| --- | --- |
| `runtime-state PROJECT` | Read-only JSON for a recognized unit bound to this UID/project; works when stopped and during journaled recovery. |
| `runtime-prepare PROJECT AUTH_SHA` | Verify the old artifacts and idle state, durably journal enabled/active, disable and stop. |
| `runtime-upgrade PROJECT AUTH_SHA` | Require prepared state, verify all current pins, publish new unit/cache, restore enabled/active, verify, then clear the root journal. |
| `runtime-abort PROJECT AUTH_SHA` | Stop either recognized transaction unit and restore the old authorization while retaining the recovery journal. User bytes may still be new. |
| `runtime-recover PROJECT [AUTH_SHA]` | Require verified old user bytes, restore the old cache/service state and clear the journal. |
| `runtime-disable` / `runtime-enable` | Verify ownership and idle state; retain all project data. Empty retained profile namespaces are allowed. |
| `runtime-verify PROJECT SHA` | Verify the exact selected recognized authorization, protected artifacts and running API. |

The unprivileged `application_update.py` owns user-source snapshots and its own
journal. It does not publish new source bytes before root preparation succeeds.
On recovery it stops any still-running transaction service before restoring old
sources. If root committed and cleared its journal, frontend recovery completes
desktop publication instead of rolling back a valid active authorization.
The update guard prevents cooperative application maintenance from overlapping;
root locks separately serialize privileged operations and session checks.

No operation treats an unknown unit, drop-in, source digest, UID, project or
modified recovery file as an accepted installed revision. Source backup paths
are validated against fixed package and controller inventories.

## Sing-box component updates

The protected administrator remains distinct from application source updates.
User preparation verifies the official archive and offline configurations,
then publishes a content-addressed candidate under `data/bin/`. The root helper
copies only that expected hash into its protected candidate path. The updater
reads the non-archived profile inventory as the desktop user under the update
guard. When UoT is configured, only assigned UoT SOCKS5 proxies qualify for
preflight. The updater sends one automatic probe request and starts no browser.

The controller runs the candidate in both gateway and TUN roles. The UoT
trial adds the link-local denial, worker audits and two STUN checks to the
protected DNS and HTTPS checks. The disposable trial uses IPv4 and the
Cloudflare preset. It samples one eligible proxy. Each actual browser launch
still verifies its own settings. The protected proof binds the tested mode,
binary digest and current authorization after cleanup. The administrator
requires matching proof for `activate` (TCP) or `activate-uot` (UoT v2).
The administrator validates the requested mode against the proof without
reading user profiles as root. The updater selects the required mode.
Rollback swaps the already-authorized active and previous hashes so recovery
remains available if an upstream is offline.

The administrator checks real caller identity, selected unit, absence of
drop-ins, controller/project binding and idle state. It releases the runtime
update lock before asking systemd to start the bootstrap that needs the same
lock. Polkit invokes the root-owned administrator, never a user-owned script.

## Session lifecycle and RPC

The broker registers a protected session directory and unique unit generation
before namespace preparation. A newly created TUN namespace is recorded by its
verified network namespace identity; an ambiguous creation is left marked for
review rather than removed by name alone. An existing retained namespace is
adopted only after its topology and listener checks pass. Cleanup requires
stopped services, no remaining namespace processes and the recorded identity.
A disposable candidate trial uses the same ownership checks.

Every managed session reserves its gateway port and any loopback upstream port
until cleanup completes, including when its listeners have stopped. Sessions
may share an upstream, but neither a gateway nor a loopback upstream can
collide with another session's gateway. This is a broker-side reservation;
external applications are still subject to the live listener checks.

The UID-restricted Unix RPC has a three-second deadline for receiving the
entire newline-framed request (at most 16 KiB), not a renewed timeout for
each fragment. Duplicate JSON object fields and non-JSON numeric constants
are rejected. A separate bounded response write protects the cooperative
audit loop from a client that stops reading. These bounds cover socket I/O,
not the duration of a valid controller operation.

## Browser launch

The controller verifies namespace, relay and BPF policy before browser launch.
Normal IP-display lookup is optional and bounded; protected update trials retain
their connectivity requirement. A launch succeeds only after an active browser
unit contains an observed Firefox process with the expected UID and namespace.
Early launcher failure and timeout stop the newly created browser unit and clean
up that attempted session's network. If systemd-run itself fails after the
launch request is issued, the broker attempts to stop only that previously
absent generation. Incomplete cleanup retains its session marker and reports
both the startup and cleanup errors. Process detection does not attest that a
window is visible or a page has loaded; desktop acceptance covers those facts.

The broker checks mount aliases rather than assuming a particular home mount.
Opaque namespace mount roots are handled without accepting aliases of private
data. These checks and fail-closed policy are not relaxed to make tests pass.


## 6.1 development: managed browser identity

Browser contract 1 adds a fixed selector (`firefox` or `librewolf`) to normal
start requests; update probes cannot select a browser. The controller maintains
its own reviewed allowlist, passes the selector as an environment field to the
unprivileged launcher, and does not import user-owned code as root. The startup
proof checks the selected app's Flatpak metadata, exact private deployment path
and executable inode, the four owner UIDs, the managed namespace and current
unit generation. Only then is `browser_verified_at_start` set in the
root-owned session record. This proves an observed start, not continuous
executable attestation or trust in the authorized user's writable Flatpak
deployment. A missing or mismatched process triggers the standard startup
cleanup. The frozen 6.0 controller authorization remains recognized as a
distinct historical revision. No network rules or sing-box authorization
semantics are changed.
