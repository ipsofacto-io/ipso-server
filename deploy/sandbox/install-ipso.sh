#!/usr/bin/env bash
set -euo pipefail

arch="${TARGETARCH:-$(uname -m)}"
case "$arch" in
  amd64 | x86_64)
    archive=ipso_0.7.0_linux_amd64.tar.gz
    sum=bd3fb22623e34072effd8b9cbb97ff722a922c97cacb9bfaec965720ed852633
    ;;
  arm64 | aarch64)
    archive=ipso_0.7.0_linux_arm64.tar.gz
    sum=bad7ead0fb3d4ae663a7c46f196c911935b1a1c0338719f2cf5e0b495977ca32
    ;;
  *)
    echo "no ipso release for ${arch}" >&2
    exit 1
    ;;
esac

tmp="$(mktemp -d)"
curl -fsSL -o "${tmp}/${archive}" "https://github.com/ipsofacto-io/ipso/releases/download/v0.7.0/${archive}"
echo "${sum}  ${tmp}/${archive}" | sha256sum -c -
tar -xzf "${tmp}/${archive}" -C /usr/local/bin ipso
chmod 0755 /usr/local/bin/ipso
rm -rf "$tmp"
ipso --version
