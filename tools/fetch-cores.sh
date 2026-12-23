#!/usr/bin/env bash
# Fetch pinned native cores into app/libs/ with SHA-256 verification.
# Xray: 2dust/AndroidLibXrayLite v26.12.22 (libv2ray.aar, all 4 ABIs)
# TUN:  heiher/hev-socks5-tunnel 2.21.0 (hev-socks5-tunnel.aar, all 4 ABIs)
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p app/libs keystore

fetch() { # url file sha256
  if [ -f "app/libs/$2" ] && echo "$3  app/libs/$2" | sha256sum -c - >/dev/null 2>&1; then
    echo "cached OK: $2"; return
  fi
  echo "downloading $2"
  curl -fL --retry 3 -o "app/libs/$2.tmp" "$1"
  echo "$3  app/libs/$2.tmp" | sha256sum -c -
  mv "app/libs/$2.tmp" "app/libs/$2"
}

fetch "https://github.com/2dust/AndroidLibXrayLite/releases/download/v26.12.22/libv2ray.aar" \
  libv2ray.aar 6dd2e2a0d7a07713790b96109020667594db920153c5a0e924a7dbfa166330e0
fetch "https://github.com/heiher/hev-socks5-tunnel/releases/download/2.21.0/hev-socks5-tunnel.aar" \
  hev-socks5-tunnel.aar 1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34

# Committed release keystore is stored base64 (text-only transport).
if [ ! -f keystore/snimesh-release.jks ]; then
  base64 -d keystore/snimesh-release.jks.b64 > keystore/snimesh-release.jks
fi
ls -lh app/libs/ keystore/snimesh-release.jks
