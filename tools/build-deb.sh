#!/usr/bin/env bash
# Builds sigcurl_<version>_all.deb with dpkg-deb alone (no debhelper), for
# GitHub releases. The Launchpad/Debian path uses debian/ instead.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v dpkg-deb >/dev/null || { echo "build-deb: dpkg-deb is required" >&2; exit 1; }
version="$(cat VERSION)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
make install DESTDIR="$stage" PREFIX=/usr >/dev/null
mkdir -p "$stage/DEBIAN"
size="$(du -sk "$stage/usr" | cut -f1)"
cat > "$stage/DEBIAN/control" <<CTRL
Package: sigcurl
Version: $version
Architecture: all
Maintainer: Armen Yagisvalli <rashchedrin@users.noreply.github.com>
Installed-Size: $size
Depends: nodejs (>= 24.7), bubblewrap, curl
Recommends: shellcheck
Section: net
Priority: optional
Homepage: https://github.com/rashchedrin/sigcurl_witcurl
Description: verified and witnessed replacements for curl | sh
 sigcurl runs a script only when its author signed it and several public
 record servers agree on it. witcurl runs a script only when a pool of
 witness servers downloaded the very same bytes and recorded it.
CTRL
out="sigcurl_${version}_all.deb"
dpkg-deb --root-owner-group --build "$stage" "$out" >/dev/null
echo "$out"
