# Reach third-party notices — review candidate

**Review only. Not a complete shipped-product notice set, legal clearance, or release.** Existing product terms and independently licensed components remain unchanged.

## Verified baseline

Product main: `99652a691cd972929cf55308dc9290c267d852e9`. The deployment preparation script uses locked npm MCP dependencies, a locked Rust release build and a separate pinned Electron runtime. The browser Playwright dependencies are separate development/test dependencies in that preparation script. Actual distribution graph and platform-specific assets must be established at the selected product release HEAD.

| Source | Original archive entries verified | Original legal files collected |
| --- | ---: | ---: |
| Rust Cargo.lock | 145 | 250 |
| Browser/MCP npm locks | 98 | 101 |
| Pinned Electron Linux x64 archive | 1 | 2 |
| Total original legal files | | 353 |

See [Rust archive review](LICENSE-2.0-DEPENDENCY-AUDIT.md) and [npm archive review](LICENSE-2.0-NPM-AUDIT.md). Registry lock entries include target-specific/dev entries and may contain multiple versions of a package; counts are not counts of distinct shipped components.

## Electron and Chromium

The exact original [Electron v45.5.0 Linux x64 archive](https://github.com/electron/electron/releases/download/v45.5.0/electron-v45.5.0-linux-x64.zip) (123,890,853 bytes) matched the SHA-256 pinned by `poc/cert-verify/setup-runtime.sh`:

`36b44cd0c3d355ee74557bea2353e4539f96e1a09733a52a052bd093134a6142`

| Original archive path | Bytes | SHA-256 |
| --- | ---: | --- |
| LICENSE | 1096 | `5154e165bd6c2cc0cfbcd8916498c7abab0497923bafcd5cb07673fe8480087d` |
| LICENSES.chromium.html | 5598206 | `214152f78cc0b611f63ff8faefcc6670c4605ffbff05f092bb671e6df80ce741` |

Preserve both original files with the applicable Electron distribution. The Chromium HTML is a combined upstream notice, not a single license grant for the whole browser. No executable was installed or launched for this audit.

At observation, active product PR #92 HEAD `3d3f8484c6af15506bb37c51d53959c9d6d733c1` and Native API PR #98 HEAD `84e74cde709116f63a3fdbe43e30065849e29e5f` retained the same pinned Electron script and original Rust Core manifest. These PRs also contain development changes beyond main, including Native API dependency changes. This is evidence for reuse of the pinned Electron notice, not qualification of all their dependencies, other Chromium/Playwright binaries, RDP/IronRDP or the actual deployed runtime. Do not modify their independent development branches.

## Prepared review archive

The isolated review stage collected original bytes from verified registry tarballs and Electron ZIP, preserving original legal paths under package-specific directories and comparing each file to the earlier recorded SHA-256. A manifest records all original notice paths, sizes and hashes. No dependency code executed.

- Remote review artifact: `/tmp/datarelay-reach-license-audit.xZYZh4jN/reach-third-party-notices-review.zip`
- Original notice files: 353; uncompressed original notice bytes: 6,934,748.
- ZIP size: 1,292,641 bytes.
- ZIP SHA-256: `a8fd83fa4681d6f64c528c223435bef147c913c32a63b287c230f7e22787b355`
- Manifest SHA-256: `861d201ac374e76632cee05f86b9518cbd8ce93c6d1af39a93ce8f89d288c852`
- ZIP CRC and all 353 legal-file SHA-256 checks PASS. The two additional entries are the manifest and explicit review-only README. The temporary archive is not a GitHub release asset.

## Remaining qualification

- r-efi 6.0.0 declares MIT OR Apache-2.0 OR LGPL-2.1-or-later. No standalone legal filename was identified in its verified crate or the pinned upstream source tree at `7e1b0322d31d625f81a5656096330934f9cd835d`; verify applicable source-file notices and selected license/actual target inclusion. Do not imply it is necessarily distributed or subject to mandatory LGPL terms.
- At actual release HEAD, resolve runtime/platform/feature graph, all separately downloaded browser/native binaries, newer RDP/Native API dependencies, selected alternatives, source/attribution requirements and full release artifact inventory.
- Reuse verified original notice bytes where exact archive hashes remain unchanged. Include the controlling product LICENSE and applicable third-party notices in the exact released artifact, validate bytes and hashes, and satisfy existing release and acceptance gates. Do not apply the review draft retroactively, publish the review archive as a final notice set, or grant new rights based on this inventory.
