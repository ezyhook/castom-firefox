# Third-party software and notices

Castom Firefox is an independent project. Firefox and other upstream names are
used to identify the software with which the project interoperates; no affiliation
or endorsement is implied. Their trademarks remain the property of their respective
owners.

This source package does not bundle Firefox, its Flatpak runtime, sing-box, or
other upstream executables. These components are installed separately or obtained
through the documented installer or update workflow. RC4 downloads a pinned
official sing-box archive during installation; it does not redistribute the
archive in this source package. Their own licenses and notices apply.

Major external components include:

| Component | Upstream project |
| --- | --- |
| Firefox | [Mozilla](https://www.mozilla.org/firefox/) |
| Flatpak | [Flatpak](https://flatpak.org/) |
| Bubblewrap | [bubblewrap](https://github.com/containers/bubblewrap) |
| sing-box | [SagerNet/sing-box](https://github.com/SagerNet/sing-box) |
| GTK / PyGObject / Libsecret | [GNOME](https://www.gnome.org/) |
| systemd | [systemd](https://systemd.io/) |
| Linux / BPF | [Linux kernel](https://www.kernel.org/) |
| GnuPG | [GnuPG](https://gnupg.org/) |
| Zstandard | [Zstandard](https://github.com/facebook/zstd) |

See the README for the full dependency plan. Refer to the installed or distributed
version of each dependency for its applicable license and copyright notices.
This inventory is not an exhaustive audit of the licenses of upstream runtime
packages. No upstream dependency is relicensed by the project's GPL selection.

The separate BPF source license is described in [LICENSE-STATUS.md](LICENSE-STATUS.md).
