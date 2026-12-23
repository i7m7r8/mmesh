# SniMesh VPN

Dual-mode Android VPN client, Trojan hub server, custom SNI TLS probe, automatic port forwarding (UPnP-IGD / NAT-PMP / PCP / STUN), and hub-and-spoke mesh network (`10.66.0.0/24`) built with Kotlin and Jetpack Compose (Material 3).

## Architecture Overview

- **`core/XrayConfigBuilder.kt`** — Generates exact Xray-core JSON configs for client (Trojan outbound with arbitrary custom SNI independent of server IP, uTLS fingerprint, `pinnedPeerCertSha256`, FakeDNS, sniffing, IPv6, split-tunneling, mesh routing) and server (Trojan inbound on chosen port, local HTTP fallback, freedom outbound with private/LAN destinations blocked for clients by default). Current Xray-core removed `allowInsecure: true` (the core rejects the config), so it is never emitted: a known pin is enforced via `pinnedPeerCertSha256`, and an allow-insecure profile with no pin gets its server cert captured and pinned on first use (TOFU) before connect.
- **`core/XrayCoreBridge.kt`** — Runtime bridge to `2dust/AndroidLibXrayLite` (`libv2ray.aar`: `Libv2ray.initCoreEnv`, `newCoreController`, `CoreController.startLoop`, `stopLoop`, `queryAllOutboundTrafficStats`, `measureDelay`, `CoreCallbackHandler`).
- **`core/HevTunnelBridge.kt`** — Bridge to `heiher/hev-socks5-tunnel` (`hev.htproxy.TProxyService`) with dynamic YAML generation forwarding TUN packets to Xray's local SOCKS5 inbound (`127.0.0.1:10808`).
- **`core/FallbackHttpServer.kt`** — Real local HTTP/1.1 server on `127.0.0.1` serving a static webpage for Trojan fallback active-probe protection.
- **`core/SniProbe.kt`** — Real `SSLSocket` TLS handshake probe supporting arbitrary `SNIHostName` values, latency measurement, TLS protocol/cipher reporting, and leaf cert SHA-256 extraction.
- **`core/portforward/`** — Pure Kotlin UPnP-IGD (SSDP + SOAP `AddPortMapping`/`DeletePortMapping`/`GetExternalIPAddress`/`GetSpecificPortMappingEntry` verification + lease renewal), NAT-PMP (RFC 6886), PCP (RFC 6887), and STUN (RFC 5389) CGNAT detection. A mapping is only reported after the gateway confirms it.
- **`data/security/SecureStorage.kt`** — Android Keystore-backed AES-256-GCM encryption for Trojan passwords, mesh identities, and TLS private keys.
- **`data/security/TlsCertificateManager.kt`** — BouncyCastle ECDSA P-256 self-signed X.509 certificate generator with encrypted storage and SHA-256 fingerprint display.
- **`service/SniMeshVpnService.kt`** — Foreground `VpnService` with TUN setup, per-app exclusion, live speed notification, and network-change auto-reconnect.
- **`service/SniMeshServerService.kt`** — Foreground Hub Server service (no TUN) managing fallback HTTP, TLS cert, UPnP/NAT-PMP/PCP mappings, optional WakeLock, and cleanup on stop.
- **`res/values/` & `res/values-bn/`** — Complete English and Bengali localizations with in-app runtime switching.

## Native cores (bundled by CI, pinned + verified)

`tools/fetch-cores.sh` downloads, SHA-256-verifies and places in `app/libs/`:

- **Xray-core** — `libv2ray.aar` from AndroidLibXrayLite **v26.12.22**
  (sha256 `6dd2e2a0…330e0`, all 4 ABIs: arm64-v8a, armeabi-v7a, x86_64, x86)
- **TUN-to-SOCKS5** — `hev-socks5-tunnel.aar` from hev-socks5-tunnel **2.21.0**
  (sha256 `1bbdf035…ad34`, all 4 ABIs)

A release build without both cores fails on purpose — no dummy APK.

## Build

```bash
bash tools/fetch-cores.sh   # cores + decode committed keystore
./gradlew assembleRelease   # all-arch splits + universal, R8, signed
```

CI (`.github/workflows/release.yml`) does the same with Gradle + core cache on
every push to `main`, uploads all-arch APK artifacts, and publishes a GitHub
Release on `v*` tags. No test jobs.

Signing uses the committed keystore (`keystore/snimesh-release.jks.b64`,
password `snimesh`) so every build installs/updates over the previous one.
The key is public — rotate it before any store/public distribution.

## Auto server + worldwide Trojan link

Server auto-starts on app launch and on boot (toggles in Settings), keeps
UPnP-IGD / NAT-PMP / PCP port forwarding mapped and renewed, re-maps on
network change, and shows CGNAT honestly when inbound cannot work. The share
link is standard Trojan with any custom SNI, importable in v2rayNG / Throne /
NekoBox:

```
trojan://PASSWORD@PUBLIC_IP:8443?security=tls&type=tcp&sni=any.custom.sni&fp=chrome&allowInsecure=0&pcs=<cert-sha256>#SniMesh
```

The server accepts any SNI (`rejectUnknownSni=false`) with its self-signed
cert; clients pin it via `pcs`, so `allowInsecure=0`. Exit clients can reach
the internet but not the hub's LAN/private ranges unless the explicit
"Allow clients to reach my LAN" setting is enabled. Worldwide reachability
still needs a public IP / successful port forward — behind CGNAT no SNI
trick makes inbound work, and the app says so.

## Two-phone test checklist

1. Phone A (server): open app → server auto-starts → Server tab shows
   Running, port-forward Mapped (or honest CGNAT warning), copy Trojan link.
2. Phone B: import link in SniMesh, v2rayNG or Throne → connect → browse.
3. Change SNI to any domain on B → reconnect → still works.
4. Reboot A → server comes back by itself; B reconnects.
