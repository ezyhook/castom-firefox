# Historical test payloads

`rc1/` is the existing immutable pre-relocation fixture.

`rc2-payload.tar.xz` contains the exact 62 payload files from commit
`af4f49bfa6e2b9bab751999a0ab7e14af11aacf4`. Its SHA-256 is
`0c9b009f6557b37d3299ae7fb1a9d191a3d389feadeb07eff9d3d8e2535a8447`.
The archive uses sorted regular files, original executable bits, zero timestamps
and no owner metadata. `test_installer.py` verifies each file against
`manifest.json`'s immutable `legacy_payload` entries before creating an RC2 test
installation. New application code must not silently replace this fixture.

These files are development inputs. `build_release.py` excludes the entire
`tests/` tree from installation archives. The separate `original/` directory is
still required by the retained compatibility package verifier and is included.

`rc4-cache-402ef12.tar.xz` contains the exact payload and seven controller
source artifacts from commit `402ef1214b192fb6a62d27417168d51ea9ff4b01`.
Its SHA-256 is `61c7da5a07d61477f3102d76fd81b0377bcb5db62b6e2bd064ebfdc331d67165`.
`test_application_update.py` verifies its complete payload against the published
manifest revision and every controller artifact against the historical root pins.
It exercises source updates, interrupted writes and recovery on real files;
privileged ownership, systemd/BPF and desktop publication use a test adapter.

### release-6.0-payload.tar.xz

Frozen regular source files from the verified installation archive for the
published `v6.0-candidate` commit `39c3d98fa4007c83a38bc53ac7e1b50e06ebe45e`.
Contains only the 61 application payload files; no user data, binaries or
upstream Flatpak components. Tests verify the complete published payload
digest before simulating a source upgrade. This fixture is excluded from
installation archives and prevents future source changes from implicitly
reconstructing a non-existent historical revision.
