#!/usr/bin/env bash
# Assemble the bundles used to import the release into a package repository.
# Both contain every .deb plus the matching source package (.dsc and source
# tar) and the per-architecture .buildinfo files:
#   - smart-http-auth-<version>-repo.tar     uncompressed
#   - smart-http-auth_<version>_all.tar.gz   compressed, with SHA256SUMS
# Raw binaries and the bundles themselves are kept outside and checksummed.
#
# Usage: scripts/make-repo-tar.sh [incoming-dir] [dist-dir]
set -euo pipefail

cd "$(dirname "$0")/.."

VERSION=$(sed -n 's/^[[:space:]]*VERSION[[:space:]]\{1,\}\([0-9][0-9.]*\).*/\1/p' CMakeLists.txt | head -n 1)
[ -n "$VERSION" ] || { echo "cannot parse project version from CMakeLists.txt" >&2; exit 1; }
SRC=${1:-incoming}
DIST=${2:-dist}

shopt -s nullglob
debs=("$SRC"/*.deb)
dscs=("$SRC"/*.dsc)
sources=("$SRC"/*.tar.xz)
buildinfos=("$SRC"/*.buildinfo)
[ ${#debs[@]} -gt 0 ] || { echo "no .deb in $SRC" >&2; exit 1; }
[ ${#dscs[@]} -gt 0 ] || { echo "no .dsc in $SRC" >&2; exit 1; }
[ ${#sources[@]} -gt 0 ] || { echo "no source tar in $SRC" >&2; exit 1; }
[ ${#buildinfos[@]} -gt 0 ] || { echo "no .buildinfo in $SRC" >&2; exit 1; }

rm -rf "$DIST"
mkdir -p "$DIST"
REPO_STAGE=$(mktemp -d)
trap 'rm -rf "$REPO_STAGE"' EXIT

cp "${debs[@]}" "${dscs[@]}" "${sources[@]}" "${buildinfos[@]}" "$REPO_STAGE"/
TARBALL="$DIST/smart-http-auth-$VERSION-repo.tar"
case "$TARBALL" in
  /*) ;;
  *) TARBALL="$(pwd)/$TARBALL" ;;
esac
( cd "$REPO_STAGE" && tar -cf "$TARBALL" ./* )

ALL_STAGE=$(mktemp -d)
trap 'rm -rf "$REPO_STAGE" "$ALL_STAGE"' EXIT
cp "${debs[@]}" "${dscs[@]}" "${sources[@]}" "${buildinfos[@]}" "$ALL_STAGE"/
cp README.md LICENSE "$ALL_STAGE"/
(
  cd "$ALL_STAGE"
  find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\n' \
    | sort | xargs -r sha256sum > SHA256SUMS
)
ALL_TAR="$DIST/smart-http-auth_${VERSION}_all.tar.gz"
case "$ALL_TAR" in
  /*) ;;
  *) ALL_TAR="$(pwd)/$ALL_TAR" ;;
esac
( cd "$ALL_STAGE" && tar -czf "$ALL_TAR" ./* )

cp "${debs[@]}" "$DIST"/
for f in "$SRC"/smart-http-auth-*-linux-*; do
  [ -f "$f" ] && cp "$f" "$DIST"/
done

cd "$DIST"
files=(./*.deb ./*.tar ./*.tar.gz)
for f in ./smart-http-auth-*-linux-*; do
  [ -f "$f" ] && files+=("$f")
done
sha256sum "${files[@]}" > sha256sums.txt

echo "==> repo tar: $TARBALL"
echo "==> all tar:  $ALL_TAR"
ls -lh
