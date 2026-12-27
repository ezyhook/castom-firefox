# 6.0 publication handoff

The pinned artifact is the selected 6.0 candidate, not stable-qualified.
[Release notes](RELEASE-NOTES-6.0.md) are ready to use as the GitHub Release body.
The published RC4 tag and release are not replaced.

## Pinned inputs

| Item | Value |
| --- | --- |
| Product payload version | `6.0` |
| Source commit | `39c3d98fa4007c83a38bc53ac7e1b50e06ebe45e` |
| Source branch | `develop/tun-network` (use the commit, not a moving branch) |
| Verified CI run | [52098706215](https://github.com/ezyhook/castom-firefox/actions/runs/52098706215) |
| CI artifact | [verified-installation-artifact](https://github.com/ezyhook/castom-firefox/actions/runs/52098706215/artifacts/17972280355) |
| Archive | `castom-firefox-6.0-39c3d98fa400.tar.gz` |
| SHA-256 | `28b74356e8cc00e1da9b81b58359dc8e2cf5577c859955f767f267dd32fc21f8` |
| Receipt | `castom-firefox-6.0-39c3d98fa400.tar.json` |
| Archive files | 109 |
| Qualification channel | `candidate` |
| Desktop acceptance | `not-attested` |

The exact source run passed all 44 current suites (443 discovered tests;
seven root-only skips), nine historical suites (283 tests), seven reviewed
root simulations and archive verification. The extracted installer could
plan an absent deployment without changing it. Two reproducible builds
matched the archive SHA-256 from CI. These are source/artifact results;
the acceptance gate remains separate.

The archive contains the application payload and installer/helper modules,
protected runtime sources, compatibility inputs, documentation, GPL license
texts and third-party notices. It excludes development experiments, tests,
fixtures, private profiles/archives/backups, runtime binaries and live data.
A package inventory is not an exhaustive audit of the licenses of upstream
runtime dependencies.

## Candidate release (draft first)

1. Download the **verified-installation-artifact** from the pinned run and
   extract the workflow ZIP. Do not distribute that whole ZIP as the
   installation archive.
2. Keep the installation archive, `SHA256SUMS`, and the matching JSON receipt.
   Verify the checksum within the extracted workflow artifact:

   ```bash
   sha256sum --check SHA256SUMS
   ```

   Compare the digest and source commit in the receipt with the pinned values
   above. Verify `channel: candidate` and `desktop_acceptance: not-attested`.
   If the workflow artifact expires, rebuild from a clean detached checkout
   of the exact pinned commit with the ordinary builder (no stable flag);
   compare its digest with the pinned digest before using it.
3. In [GitHub Releases](https://github.com/ezyhook/castom-firefox/releases/new),
   prepare a draft. Proposed prerelease tag: `v6.0-candidate`. Target the
   exact source commit above, not `main`, the current branch head or a
   later documentation-only commit. Do not move an existing tag. Proposed
   title: **Castom Firefox 6.0 — release candidate**. Set the prerelease
   option and keep the release as a draft until the maintainer approves
   public candidate publication.
4. Use [RELEASE-NOTES-6.0.md](RELEASE-NOTES-6.0.md) as the body; attach the
   named installation archive, checksum file and matching receipt.
   The GitHub-generated source ZIP/tarball is not the verified installer.
   Do not attach private logs, acceptance state, credentials, personal
   browser/proxy settings or host screenshots.
5. Review the draft, assets/checksums and candidate label before publishing.
   Do not claim stable support or make the candidate a stable latest release.

## Stable release gate

The stable-shaped tag `v6.0` remains reserved. The archive's exact SHA-256
must be accepted for all required scenarios before producing a
stable-qualified receipt. Real clean installation and incomplete desktop
scenarios are not inferred from prior development tests or CI. Do not generate
a passing acceptance JSON from incomplete data, disable the stable build gate,
or publish a normal stable release from this candidate receipt.

If/when complete external acceptance is reviewed, keep the same shipped bytes,
prepare the truthful acceptance record and follow `build_release.py --stable
--acceptance release-acceptance.json` and tag CI. A documentation-only
repository handoff is not a new qualified installer revision. All files
selected by the release builder (including README and packaged documentation)
remain frozen at the pinned candidate. The changelog and these two handoff
documents are intentionally outside the installation archive. A later change
to any shipped byte creates a different archive and invalidates the existing
digest binding. No previously completed test is rerun merely to write these
unshipped release notes.
