# Source test layout

All automated source tests live here. Run commands from the **repository root**
as a normal user:

```sh
python3 -B run_tests.py
python3 -B run_tests.py --group current
python3 -B run_tests.py --group legacy
python3 -B -m tests.network.test_managed_udp
python3 -B -m unittest -v tests.browsers.test_librewolf_portal_probe
```

| Directory | Coverage |
| --- | --- |
| `installer/` | Installation, application updates, recovery and lifecycle |
| `runtime/` | Protected controller, systemd, runtime updates, mount policy |
| `network/` | SOCKS, DNS, TUN, UDP/UoT, HTTP/3 and network policy |
| `browsers/` | Firefox/LibreWolf identity, portal isolation and audio |
| `storage/` | Profile/catalogue data, backups and transfers |
| `ui/` | Desktop integrations and icons |
| `release/` | Archive integrity, source review, qualification tools and runner |
| `legacy/` | Historical migration and compatibility adapters |
| `legacy/compat/` | Historical integration suites and supporting files staged by `legacy/test_current.py` |
| `fixtures/` | Frozen historical payloads and controller inputs; not runnable suites |

Add new `test_*.py` suites to a topical package with an `__init__.py`. New
current-product suites are discovered automatically, including nested packages.
The legacy adapter alone stages and executes `legacy/compat/`; discovering
those files directly would execute them outside their intended fixture layout.
Do not replace immutable fixtures to make a regression pass.

`run_tests.py` runs each independently selected suite in a separate process,
with a timeout and return code report. `--json` writes repository-relative
suite paths. The old root scripts `test_current.py`, `test_installer.py` and
`test_universal.py` are source-only compatibility launchers for the unchanged
installer's historical commands; they contain no tests and are not discovered.

Only the existing seven explicitly named temporary-filesystem simulations
may run as root, through `run_tests.py --root-simulations` in reviewed CI.
Normal recursive discovery is never used with privileges. Tests and their
fixtures are excluded from the installation archive. Real desktop and network
qualification scripts remain under `experiments/` and are separate evidence.
