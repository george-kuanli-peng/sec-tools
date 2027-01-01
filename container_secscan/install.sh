#!/usr/bin/env bash
# Install the Trivy version pinned in trivy.lock into ./tools, after checking its SHA-256.
# Usage: ./install.sh [--with-deps] [--from-file trivy_<version>_Linux-<arch>.tar.gz]
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
die() { echo "錯誤：$*" >&2; exit 1; }

file='' deps=0
while [ $# -gt 0 ]; do
  case $1 in
    --with-deps) deps=1; shift ;;
    --from-file) [ $# -ge 2 ] || die "--from-file 需要一個檔案"; file=$2; shift 2 ;;
    *) die "用法：./install.sh [--with-deps] [--from-file FILE]" ;;
  esac
done

if [ "$deps" = 1 ]; then
  sudo=; [ "$(id -u)" = 0 ] || sudo=sudo
  $sudo apt-get update
  $sudo apt-get install -y --no-install-recommends ca-certificates curl jq
fi

version=$(awk '$1 == "version" { print $2 }' "$root/trivy.lock")
case $(uname -m) in
  x86_64) arch=Linux-64bit ;;
  aarch64|arm64) arch=Linux-ARM64 ;;
  *) die "不支援的架構 $(uname -m)" ;;
esac
sha=$(awk -v a="$arch" '$1 == a { print $2 }' "$root/trivy.lock")
[ -n "$version" ] && [ -n "$sha" ] || die "trivy.lock 缺少版本或 $arch 的 SHA-256"

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
name=trivy_${version}_$arch.tar.gz
if [ -n "$file" ]; then
  cp "$file" "$tmp/$name"
else
  command -v curl >/dev/null || die "找不到 curl，請加上 --with-deps"
  curl -fsSL --proto '=https' --retry 3 -o "$tmp/$name" \
    "https://github.com/aquasecurity/trivy/releases/download/v$version/$name"
fi
echo "$sha  $tmp/$name" | sha256sum -c - >/dev/null || die "SHA-256 不符，已中止安裝"

mkdir "$tmp/out"
tar -xzf "$tmp/$name" -C "$tmp/out" --no-same-owner trivy
mkdir -p "$root/tools/trivy-$version"
install -m 0755 "$tmp/out/trivy" "$root/tools/trivy-$version/trivy"
echo "已安裝 Trivy $version：$root/tools/trivy-$version/trivy"
command -v jq >/dev/null || echo "注意：尚未安裝 jq，請執行 ./install.sh --with-deps"
command -v docker >/dev/null || echo "注意：尚未安裝 Docker Engine，請依 https://docs.docker.com/engine/install/ 安裝"
