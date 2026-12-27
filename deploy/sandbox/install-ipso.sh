#!/usr/bin/env bash
set -euo pipefail

arch="${TARGETARCH:-$(uname -m)}"
case "$arch" in
  amd64 | x86_64)
    archive=ipso_0.8.1_linux_amd64.tar.gz
    sum=34b98b2816d02897d686fa6c6122beb16881a3e16f449fadfcc1fe31bd70fe4e
    ;;
  arm64 | aarch64)
    archive=ipso_0.8.1_linux_arm64.tar.gz
    sum=85acba91f501cf33408495820d2ba137dfac86730465ed7c82ac8edc829705c1
    ;;
  *)
    echo "no ipso release for ${arch}" >&2
    exit 1
    ;;
esac

tmp="$(mktemp -d)"
curl -fsSL -o "${tmp}/${archive}" "https://github.com/ipsofacto-io/ipso/releases/download/v0.8.1/${archive}"
echo "${sum}  ${tmp}/${archive}" | sha256sum -c -
tar -xzf "${tmp}/${archive}" -C /usr/local/bin ipso
chmod 0755 /usr/local/bin/ipso
rm -rf "$tmp"
ipso --version
