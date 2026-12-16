#!/usr/bin/env bash
# Builds sigcurl-<version>-1.noarch.rpm with rpmbuild from the same staged
# tree as the .deb (make install), for GitHub releases: Fedora, RHEL and
# openSUSE. CI installs rpm on Ubuntu to run this.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v rpmbuild >/dev/null || { echo "build-rpm: rpmbuild is required (sudo apt install rpm)" >&2; exit 1; }
version="$(cat VERSION)"
top="$(mktemp -d)"
trap 'rm -rf "$top"' EXIT
stage="$top/stage"
make install DESTDIR="$stage" PREFIX=/usr >/dev/null
mkdir -p "$top/SPECS"
cat > "$top/SPECS/sigcurl.spec" <<SPEC
Name: sigcurl
Version: $version
Release: 1
Summary: verified and witnessed replacements for curl | sh
License: Apache-2.0
URL: https://github.com/rashchedrin/sigcurl_witcurl
BuildArch: noarch
Requires: nodejs >= 24.7, bubblewrap, curl
Recommends: ShellCheck

%description
sigcurl runs a script only when its author signed it and several public
record servers agree on it. witcurl runs a script only when a pool of
witness servers downloaded the very same bytes and recorded it.

%install
cp -a $stage/. %{buildroot}/

%files
/usr/bin/sigcurl
/usr/bin/witcurl
/usr/share/sigcurl
%doc /usr/share/doc/sigcurl
SPEC
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" rpmbuild --quiet --define "_topdir $top" --define "use_source_date_epoch_as_buildtime 1" -bb "$top/SPECS/sigcurl.spec"
out="sigcurl-${version}-1.noarch.rpm"
cp "$top/RPMS/noarch/$out" "$out"
echo "$out"
