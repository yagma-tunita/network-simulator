#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

ver="$(tr -d '\r\n' < VERSION)"
rel="${ver}-beta"
os="$(uname -s)"
arch="$(uname -m)"

case "$os" in
    Linux*)  plat="linux" ;;
    Darwin*) plat="macos" ;;
    *)       plat="$(printf '%s' "$os" | tr '[:upper:]' '[:lower:]')" ;;
esac
case "$arch" in
    x86_64|amd64) arch="x64" ;;
    arm64|aarch64) arch="arm64" ;;
esac
plat="${plat}-${arch}"

make -j"${JOBS:-4}" ysn

stage="dist/stage-${plat}"
rm -rf "$stage"
mkdir -p "$stage"
cp ysn "$stage/ysn"
chmod 755 "$stage/ysn"
cp -r docs examples "$stage/"
cp README.md RELEASE_NOTES.md CODE_SIGNING.md LICENSE COPYRIGHT THIRD_PARTY_NOTICES.md \
   SOURCE-CODE.md CONTRIBUTING.md SECURITY.md VERSION CHANGELOG.md "$stage/"

bin="dist/yanas-net-${rel}-${plat}.tar.gz"
src="dist/yanas-net-${rel}-src-${plat}.tar.gz"
rm -f "$bin" "$src"
tar czf "$bin" -C "$stage" .
tar czf "$src" \
    --exclude='*.o' --exclude='*.a' --exclude='*.d' --exclude='*.gcda' \
    --exclude='*.gcno' --exclude='*.gcov' --exclude='dist' --exclude='build' \
    --exclude='.git' \
    core device link engine topo netstack app script tests win docs examples \
    third_party packaging tools .github \
    CMakeLists.txt CMakePresets.json Makefile .clang-tidy .gitignore .gitattributes \
    README.md RELEASE_NOTES.md CODE_SIGNING.md LICENSE COPYRIGHT THIRD_PARTY_NOTICES.md \
    SOURCE-CODE.md CONTRIBUTING.md SECURITY.md VERSION CHANGELOG.md \
    DEVELOPMENT_LOG.md

sums="dist/SHA256SUMS-${plat}.txt"
if command -v sha256sum >/dev/null 2>&1; then
    ( cd dist && sha256sum "$(basename "$bin")" "$(basename "$src")" > \
        "$(basename "$sums")" )
else
    ( cd dist && shasum -a 256 "$(basename "$bin")" "$(basename "$src")" > \
        "$(basename "$sums")" )
fi

rm -rf "$stage"
echo "wrote $bin"
echo "wrote $src"
echo "wrote $sums"
