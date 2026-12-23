# SniMesh VPN

Dual-mode Android VPN client, Trojan hub server, custom SNI TLS probe, automatic port forwarding (UPnP-IGD / NAT-PMP / PCP / STUN), and hub-and-spoke mesh network (`10.66.0.0/24`) built with Kotlin and Jetpack Compose (Material 3).

## Architecture Overview

- **`core/XrayConfigBuilder.kt`** — Generates exact Xray-core JSON configs for client (Trojan outbound with arbitrary custom SNI independent of server IP, uTLS fingerprint, `allowInsecure`, `pinnedPeerCertSha256`, FakeDNS, sniffing, IPv6, split-tunneling, mesh routing) and server (Trojan inbound on chosen port, local HTTP fallback, freedom outbound).
- **`core/XrayCoreBridge.kt`** — Runtime bridge to `2dust/AndroidLibXrayLite` (`libv2ray.aar`: `Libv2ray.initCoreEnv`, `newCoreController`, `CoreController.startLoop`, `stopLoop`, `queryAllOutboundTrafficStats`, `measureDelay`, `CoreCallbackHandler`).
- **`core/HevTunnelBridge.kt`** — Bridge to `heiher/hev-socks5-tunnel` (`hev.htproxy.TProxyService`) with dynamic YAML generation forwarding TUN packets to Xray's local SOCKS5 inbound (`127.0.0.1:10808`).
- **`core/FallbackHttpServer.kt`** — Real local HTTP/1.1 server on `127.0.0.1` serving a static webpage for Trojan fallback active-probe protection.
- **`core/SniProbe.kt`** — Real `SSLSocket` TLS handshake probe supporting arbitrary `SNIHostName` values, latency measurement, TLS protocol/cipher reporting, and leaf cert SHA-256 extraction.
- **`core/portforward/`** — Pure Kotlin UPnP-IGD (SSDP + SOAP `AddPortMapping`/`DeletePortMapping`/`GetExternalIPAddress` + lease renewal), NAT-PMP (RFC 6886), PCP (RFC 6887), and STUN (RFC 5389) CGNAT detection.
- **`data/security/SecureStorage.kt`** — Android Keystore-backed AES-256-GCM encryption for Trojan passwords, mesh identities, and TLS private keys.
- **`data/security/TlsCertificateManager.kt`** — BouncyCastle ECDSA P-256 self-signed X.509 certificate generator with encrypted storage and SHA-256 fingerprint display.
- **`service/SniMeshVpnService.kt`** — Foreground `VpnService` with TUN setup, per-app exclusion, live speed notification, and network-change auto-reconnect.
- **`service/SniMeshServerService.kt`** — Foreground Hub Server service (no TUN) managing fallback HTTP, TLS cert, UPnP/NAT-PMP/PCP mappings, optional WakeLock, and cleanup on stop.
- **`res/values/` & `res/values-bn/`** — Complete English and Bengali localizations with in-app runtime switching.

## Bundling the Native Core AARs (Required for Live Tunneling)

Neither `AndroidLibXrayLite` nor `hev-socks5-tunnel` is published on Maven Central or JitPack. `app/build.gradle.kts` automatically picks up any `.aar` or `.jar` placed in `app/libs/`.

1. **Xray-core (`libv2ray.aar`)** — Download the latest release (`v26.12.11` or newer) from:
   <https://github.com/2dust/AndroidLibXrayLite/releases>
   Place `libv2ray.aar` at `app/libs/libv2ray.aar`.

2. **TUN-to-SOCKS5 (`hev-socks5-tunnel.aar`)** — Download the prebuilt AAR from:
   <https://github.com/heiher/hev-socks5-tunnel/releases>
   Place `hev-socks5-tunnel.aar` at `app/libs/hev-socks5-tunnel.aar`.

   *Alternatively*, build `hev-socks5-tunnel` from source via Android NDK (`ndk-build`) with `PKGNAME=hev/htproxy` and `CLSNAME=TProxyService`.

3. Sync Gradle and rebuild. Until both AARs are placed in `app/libs/`, the app runs cleanly and shows an honest notice banner; TLS SNI probing, BouncyCastle certificate generation, HTTP fallback server, UPnP/NAT-PMP/PCP/STUN, profiles, QR generation/scanning, and mesh configuration remain fully functional without faking or simulating traffic or stats.

## Build Instructions

```bash
./gradlew assembleDebug
```

For an `arm64-v8a` release build with R8 minification, enable `isMinifyEnabled = true` and add an `abi` splits block in `app/build.gradle.kts` once your release keystore environment variables (`KEYSTORE_PATH`, `STORE_PASSWORD`, `KEY_PASSWORD`) are configured.
