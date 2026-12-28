# License scope

The maintainer confirmed the right to publish the project sources and approved
these licenses for the original project material:

- Original userspace, installer, controller, tests, documentation and artwork:
  GNU General Public License version 3 only (`GPL-3.0-only`), see [LICENSE](LICENSE).
- Original BPF source in the three paths listed below: GNU General Public License
  version 2 or (at your option) any later version (`GPL-2.0-or-later`). See
  [the GPL version 2 text](LICENSES/GPL-2.0-or-later.txt).

Third-party material, if present, retains its original license and notices.
External dependencies are not relicensed by this project.

## BPF source license

The following copies are expressly licensed under `GPL-2.0-or-later`:

- `payload/system/controller/filter.c`
- `tests/fixtures/rc1/v5.5/system/filter.c`
- `tests/legacy/compat/core/system/filter.c`

You may redistribute and/or modify these files under the terms of the GNU
General Public License as published by the Free Software Foundation, either
version 2 of the License, or (at your option) any later version.

The maintainer confirmed the right to publish this material and approved this
separate license. The copies are kept byte-identical to the RC3 sources to
preserve the installation manifest and historical migration fixtures. The
kernel loader declaration `char LICENSE[] SEC("license") = "GPL";` remains
unchanged; it describes kernel licensing compatibility, not the complete
copyright terms. This document states the source license explicitly.

See the [Linux kernel BPF licensing documentation](https://docs.kernel.org/bpf/bpf_licensing.html)
and [third-party notices](THIRD-PARTY-NOTICES.md).
