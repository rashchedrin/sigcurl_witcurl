#!/usr/bin/env bash
# dcurl in one command.
#   ./run.sh <dcurl args>     the CLI (./run.sh help)
#   ./run.sh lcurl <args>     lcurl, the witnessed curl | sh (./run.sh lcurl help)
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

need node "Node.js 24+ runs dcurl"
case "${1:-}" in
  test)
    cd "$DIR"
    need bwrap "bubblewrap is dcurl's sandbox"
    shift
    exec node --test "${@:-test/}"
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
  lcurl)
    shift
    exec node "$DIR/src/lcurl_cli.ts" "$@"
    ;;
  *)
    exec node "$DIR/src/cli.ts" "$@"
    ;;
esac
