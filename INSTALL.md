# How Bend2 was installed (no curl | sh)

Bend2's official install is `curl -fsSL https://bend-lang.com/install.sh | sh`.
That script was downloaded and read. It fetches a release tarball from GitHub
and checks it against a sha256 baked into the script, but the script and its
hashes come from bend-lang.com with no signature. It was **not** run.

## Source

- `github.com/HigherOrderCO/Bend2` now only points to `github.com/bendlang/bend`.
- Pinned commit: `7ac3ae514b9b3f7caf9ba579e3a3fab012072554` (Bend 2.0.40, 2026-12-04).
  - It is a GitHub merge commit, signed with GitHub's web-flow key
    `9684 79A1 AFF9 27E3 7D1A 566B B569 0EEE BB95 2194`, from
    https://github.com/web-flow.gpg. `git verify-commit` reports a good
    signature.
  - This only proves GitHub made the merge. It says nothing about the authors.
  - The upstream repository has no signed tags.
- Checkout: `~/apps/bend2/src`.
  - It is a blobless, sparse clone holding `bend2/ guide/ tests/ demos/` and
    the top-level docs. Git checks every object against the pinned commit's
    tree hashes.

```bash
mkdir -p ~/apps/bend2/src && cd ~/apps/bend2/src
git init && git remote add origin https://github.com/bendlang/bend
git config remote.origin.promisor true && git config remote.origin.partialclonefilter blob:none
git fetch --depth 1 --filter=blob:none origin 7ac3ae514b9b3f7caf9ba579e3a3fab012072554
git sparse-checkout set --no-cone '/bend2/*' '!/bend2/docs/' '/guide/' '/tests/' '/demos/' '/*.md' '/LICENSE' '/WONTFIX.txt'
git checkout FETCH_HEAD
GNUPGHOME=~/apps/bend2/verify/gnupg git verify-commit HEAD
```

There is nothing to compile. Bend2 is TypeScript (`bend2/main.ts`) that runs
on Bun. Bend 2.0.40 has no package dependencies at runtime; `bun.lock` lists
only `@types/bun`.

## Toolchain: Bun 1.4.5

- Source: the npm registry package `@oven/bun-linux-x64@1.4.5`. This is Bun's
  official binary distribution channel, and it was much faster than GitHub
  from this machine.
- Verification, done by `toolchain/verify_npm_tarball.py`:
  - the sha512 `integrity` and sha1 `shasum` from the registry metadata;
  - the npm registry's ECDSA P-256 signature over `name@version:integrity`,
    checked against the keys at https://registry.npmjs.org/-/npm/v1/keys.
- Tarball sha256: `0c72edca57b0cbf0a07a242daf0ea8ea96711827f042b80a1c383ce1cc51c771`.
- No sudo, no shell profile edits, nothing installed outside `~/apps/bend2`.

Bend is invoked as `bun --no-env-file ~/apps/bend2/src/bend2/main.ts`, with
`BEND_NO_TELEMETRY=1` (see `run.sh`). Run this way from a checkout, Bend
reads any `bunfig.toml` it finds, so run it only on trusted directories.

## For `--verdict`: Lean 4.34.0

`bend --verdict` re-checks the proofs with BendTT, Bend's small kernel. The
kernel's soundness is proven in Lean (`bend2/bendtt.lean`), and the kernel
itself is built from that file with Lean v4.34.0.

- Source: the GitHub release asset `lean-4.34.0-linux.tar.zst` from
  `leanprover/lean4`.
- Check: its sha256,
  `caaa98356098c85dc0fcbbd28e1ec66f39eb6551829972b752ff20e1286b646b`, matches
  the `digest` that the GitHub API publishes for that asset.
  - The archive itself is not signed. This check only proves the bytes are
    the ones GitHub serves for that release.
- Unpacked to `~/apps/bend2/toolchain/lean/lean-4.34.0-linux`.
  - `run.sh laws` puts its `bin` first on `PATH`.
  - Bend caches the built kernel in `~/.bend/bendtt/<hash>/bendtt`.
