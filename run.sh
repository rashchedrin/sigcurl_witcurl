#!/usr/bin/env bash
# sigcurl in one command.
#   ./run.sh <sigcurl args>     the CLI (./run.sh help)
#   ./run.sh witcurl <args>   witcurl, the witnessed curl | sh (./run.sh witcurl help)
#   ./run.sh doctor           check that every dependency is installed
#   ./run.sh test             the test suite
#   ./run.sh laws             check every law, with Bend's proven kernel too
#   ./run.sh build-core       compile laws/core.bend to laws/core.mjs
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"

BEND2_HOME="${BEND2_HOME:-$HOME/apps/bend2}"
BUN="${BUN:-$BEND2_HOME/toolchain/bun-1.4.5/package/bin/bun}"
BEND_SRC="$BEND2_HOME/src/bend2/main.ts"
LEAN_BIN="$BEND2_HOME/toolchain/lean/lean-4.34.0-linux/bin"
# the CLI keeps the caller's directory, so relative paths work; the rest run in the project

need() { command -v "$1" >/dev/null 2>&1 || { echo "run.sh: $1 is required ($2)" >&2; exit 1; }; }
bend() {
  [ -x "$BUN" ] || { echo "run.sh: no bun at $BUN; see INSTALL.md" >&2; exit 1; }
  [ -f "$BEND_SRC" ] || { echo "run.sh: no Bend2 checkout at $BEND_SRC; see INSTALL.md" >&2; exit 1; }
  BEND_NO_TELEMETRY=1 "$BUN" --no-env-file "$BEND_SRC" "$@"
}

need node "Node.js 24.7+ runs sigcurl"
# signatures are post-quantum hybrids (ML-DSA): Node 24.7+ with OpenSSL 3.5,
# which also strips TypeScript types by itself
TS=()
if ! node -e 'require("node:crypto").generateKeyPairSync("ml-dsa-87")' 2>/dev/null || [ "$(node -p 'Boolean(process.features.typescript)')" != true ]; then
  echo "run.sh: Node.js $(node --version) at $(command -v node) is too old; sigcurl needs 24.7+ (ML-DSA signatures, OpenSSL 3.5)" >&2
  exit 1
fi
case "${1:-}" in
  doctor)
    # name, needed for, install hint
    ok=0
    check() { if command -v "$1" >/dev/null 2>&1; then printf '  ok       %-11s %s\n' "$1" "$2"; else printf '  MISSING  %-11s %s  (%s)\n' "$1" "$2" "$3"; [ "$4" = required ] && ok=1; fi; return 0; }
    check node       "runs sigcurl and witcurl"          "Node.js 24.7+: https://nodejs.org (distributions ship older ones)" required
    check bwrap      "the sandbox"                     "sudo apt install bubblewrap" required
    check curl       "fetching scripts (witcurl)"      "sudo apt install curl" required
    check shellcheck "--lint (warn by default)"        "sudo apt install shellcheck" optional
    [ -x "$BUN" ] && echo "  ok       bun         Bend2 (./run.sh laws, build-core)" || echo "  MISSING  bun         Bend2 (see INSTALL.md)"
    [ -d "$LEAN_BIN" ] && echo "  ok       lean        --verdict (./run.sh laws)" || echo "  MISSING  lean        --verdict (see INSTALL.md)"
    exit $ok
    ;;
  test)
    cd "$DIR"
    need bwrap "bubblewrap is sigcurl's sandbox"
    shift
    if [ $# -eq 0 ]; then set -- test/*.test.ts; fi
    exec node ${TS[@]+"${TS[@]}"} --test "$@"
    ;;
  laws)
    cd "$DIR"
    bend laws/PROOF.bend
    # the core that runs must be the core that was proven
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    bend laws/core.bend -o "$tmp/core.mjs"
    cmp -s "$tmp/core.mjs" laws/core.mjs || { echo "run.sh: laws/core.mjs is stale; ./run.sh build-core" >&2; exit 1; }
    echo "laws/core.mjs matches laws/core.bend"
    PATH="$LEAN_BIN:$PATH" env BEND_NO_TELEMETRY=1 "$BUN" --no-env-file "$BEND_SRC" laws/PROOF.bend --verdict
    ;;
  build-core)
    cd "$DIR"
    bend laws/core.bend -o laws/core.mjs
    echo "wrote laws/core.mjs"
    exit 0
    ;;
  witcurl)
    shift
    exec node ${TS[@]+"${TS[@]}"} "$DIR/src/witcurl_cli.ts" "$@"
    ;;
  *)
    exec node ${TS[@]+"${TS[@]}"} "$DIR/src/cli.ts" "$@"
    ;;
esac
