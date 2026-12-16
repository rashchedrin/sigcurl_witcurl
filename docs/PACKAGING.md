# Packaging and distribution

The goal is `apt install sigcurl`, `snap install sigcurl`, `brew install sigcurl`,
`pacman -S sigcurl` and `nix profile install`. Every channel builds from one
artifact: the **release tarball** that CI makes for each `v*` tag.

## What the package contains, and needs

- **Contents:** plain JavaScript in `dist/` (built by `make build`), the
  Bend-compiled decision core `laws/core.mjs`, and the two launchers
  `sigcurl` and `witcurl`. It has no npm dependencies.
- **Not needed at runtime:** Bend2 and Bun. The core is compiled once, its
  laws are checked in CI, and the result is committed. Lean is only for
  rechecking the proofs.
- **Runtime dependencies:**
  - `nodejs` 20 or newer;
  - `bubblewrap` (the sandbox);
  - `shellcheck`, recommended, not required.
- **Build dependency:** `make build` strips TypeScript with Node's own
  `stripTypeScriptTypes`, which needs Node 23.2 or newer. The release
  tarball ships `dist/` prebuilt, so distributions with an older `nodejs`
  (Ubuntu 26.04 has 22) can build packages from it without that.
- **Linux only:** the sandbox is bubblewrap. There is no macOS build.
- **Standard targets** for packagers:
  - `make`
  - `make check` (needs user namespaces)
  - `make install DESTDIR=… PREFIX=/usr`

## Trust in the packages themselves

A tool against `curl | sh` must not be installed by `curl | sh`, nor from
an artifact nobody can check.
- **Releases** (`.github/workflows/release.yml`): CI builds the tarball, the
  `.deb`, the `.rpm` and `SHA256SUMS` from the tagged commit, as a draft
  release. The maintainer signs every file offline with the release OpenPGP
  key (below) and only then publishes it. It signs a Sigstore
  build-provenance attestation, which anyone can check with
  `gh attestation verify <file> --repo rashchedrin/sigcurl_witcurl`. The
  tarball is reproducible: sorted entries, fixed owner, mtime from the
  commit.
- **CI dependencies:** actions are pinned by commit SHA. Bend2 is pinned by
  commit, and Bun by sha256 (see INSTALL.md).
- **Signing by each channel:**
  - Launchpad signs the PPA;
  - the Snap Store signs snaps;
  - Homebrew, AUR and Nix pin the tarball by sha256.

## Signing a release (offline, by the maintainer)

The release key never goes to CI or GitHub. Its fingerprint is printed on
the website's install section and in `packaging/aur/PKGBUILD`
(`validpgpkeys`); until the key exists both say `FINGERPRINT-PENDING`.

1. Tag and push: `git tag v0.1.0 && git push origin v0.1.0`. CI makes the
   draft release.
2. On the machine with the key, fetch it and check it is what this commit
   builds (the tarball is reproducible: `make dist-tarball` gives the same
   bytes):
   ```bash
   gh release download v0.1.0 --repo rashchedrin/sigcurl_witcurl --dir rel && cd rel
   sha256sum -c SHA256SUMS
   ```
3. Sign every file, detached and armored:
   ```bash
   for f in SHA256SUMS sigcurl-*.tar.gz sigcurl_*_all.deb sigcurl-*.noarch.rpm; do gpg --local-user <FINGERPRINT> --armor --detach-sign "$f"; done
   ```
4. Upload the signatures and publish:
   ```bash
   gh release upload v0.1.0 *.asc --repo rashchedrin/sigcurl_witcurl
   gh release edit v0.1.0 --draft=false --repo rashchedrin/sigcurl_witcurl
   ```
5. The first time: publish the public key at `site/sigcurl-release-key.asc`
   (`gpg --armor --export <FINGERPRINT>`), put its fingerprint in
   `site/index.html` and `packaging/aur/PKGBUILD` in place of
   `FINGERPRINT-PENDING`, and upload it to keys.openpgp.org.

## Channels

| Channel | In the repo now | Needs your account | Notes |
|---|---|---|---|
| GitHub Releases (`.deb`, `.rpm`, tarball, each with `.asc`) | `release.yml`, `tools/build-deb.sh`, `tools/build-rpm.sh` | none: push a `v0.1.0` tag, then sign (above) | the first channel; `sudo apt install ./sigcurl_0.1.0_all.deb`, `sudo dnf install ./sigcurl-0.1.0-1.noarch.rpm` |
| Ubuntu PPA (`apt install`) | `debian/` | Launchpad account, GPG key | `debuild -S` then `dput ppa:<you>/sigcurl`; Launchpad builds and signs |
| Own apt repository | — | a domain or GitHub Pages, a GPG key | `reprepro` or `aptly` on the release `.deb`; users add the key with `signed-by=` |
| Debian / Ubuntu archive | `debian/` | a Debian sponsor (ITP bug) | slow; needs a license and a real maintainer |
| Snap Store | `packaging/snap/snapcraft.yaml` | Snap Store account | **classic** confinement, which needs a manual review; a strict snap cannot start bubblewrap |
| Homebrew (Linux) | `packaging/homebrew/sigcurl.rb` | a tap repo `homebrew-sigcurl` | fill `sha256` from the release; homebrew-core later |
| AUR (Arch) | `packaging/aur/PKGBUILD` | AUR account, SSH key | fill `sha256sums` from the release |
| Nix | `packaging/nix/default.nix` | GitHub, for a PR to nixpkgs | can live in the repo as a flake first |

## Before the first public release

1. ~~Choose a license.~~ Done: Apache-2.0 ([LICENSE](../LICENSE)), in every packaging file.
2. Run the CI on GitHub once and fix what it finds: user namespaces on the
   runner, Node versions.
3. Tag `v0.1.0`. The release workflow publishes the tarball, the `.deb`,
   `SHA256SUMS` and the attestation.
4. Fill the release's sha256 into the Homebrew formula and the PKGBUILD.
5. Run at least two record/witness servers by different operators (see [DEPLOY.md](DEPLOY.md)). Without
   them, users have nothing to point sigcurl and witcurl at. The package
   should ship a default `config.json` listing them.
6. Then the account steps in the table, in order: PPA, Snap, Homebrew tap,
   AUR, Nix.

## Not tested yet

- The `dist/` build on Node 24: it was tested on Node 26 only. Older Node cannot run it (no ML-DSA).
- Building in a Launchpad chroot, the snap, the Homebrew formula, the AUR
  package and the Nix derivation. They are written to the standard recipes
  but have not run.
- The workflows: they have not run on GitHub yet.
