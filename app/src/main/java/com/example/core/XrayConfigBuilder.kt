package io.github.i7m7r8.snimesh.core

import io.github.i7m7r8.snimesh.domain.model.AppSettings
import io.github.i7m7r8.snimesh.domain.model.ClientProfile
import io.github.i7m7r8.snimesh.domain.model.MeshNode
import org.json.JSONArray
import org.json.JSONObject

/**
 * Generates real Xray-core JSON configurations for both Client and Server modes.
 * Supports custom SNI completely independent of server IP, certificate SHA-256 pinning,
 * uTLS fingerprint selection, FakeDNS, sniffing, split-tunneling, IPv6, Trojan fallback
 * to the local HTTP server, and mesh subnet (10.66.0.0/24) routing.
 *
 * TLS note: current Xray-core (v26.x, incl. pinned AndroidLibXrayLite v26.12.22)
 * REMOVED `allowInsecure: true` — the core rejects the whole config with
 * 'The feature "allowInsecure" has been removed and migrated to
 * "pinnedPeerCertSha256"'. This builder therefore NEVER emits
 * allowInsecure=true. A known pin is emitted as pinnedPeerCertSha256 with
 * allowInsecure=false (pin always wins over any insecure flag). With no pin,
 * TLS is verified normally; the VPN service captures+pins the server cert
 * (trust-on-first-use) before start when the user enabled allow-insecure.
 *
 * All values go through JSONObject, so no field can inject JSON structure.
 */
object XrayConfigBuilder {

    const val LOCAL_SOCKS_PORT = 10808
    const val LOCAL_HTTP_PORT = 10809
    const val LOCAL_API_PORT = 10085
    const val MESH_SUBNET_CIDR = "10.66.0.0/24"

    /** Private/reserved destinations Trojan clients must not pivot into. */
    private val PRIVATE_RESERVED_CIDRS = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
        "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32",
        "fc00::/7", "fe80::/10", "ff00::/8"
    )

    fun buildClientConfig(
        profile: ClientProfile,
        settings: AppSettings,
        effectiveSni: String = settings.customSni.ifBlank { profile.sni }.ifBlank { profile.host },
        effectiveAllowInsecure: Boolean = settings.allowInsecure || profile.allowInsecure,
        effectivePin: String = settings.pinnedCertSha256.ifBlank { profile.pinnedCertSha256 },
        effectiveFingerprint: String = settings.fingerprint.value,
        exitNode: MeshNode? = null
    ): String {
        val targetHost = exitNode?.host?.ifBlank { profile.host } ?: profile.host
        val targetPort = exitNode?.port ?: profile.port
        val targetPassword = exitNode?.password?.ifBlank { profile.password } ?: profile.password
        // Exit node: ONLY its own pin applies — a profile/settings pin for a
        // different server must never be applied to (or bypassed via) the node.
        val rawPin = if (exitNode != null) exitNode.pinnedCertSha256 else effectivePin
        val normalizedPin = TrojanLinkCodec.normalizePin(rawPin)
        // A malformed pin would make the core reject the whole config; drop it
        // loudly instead of emitting it.
        val cleanPin = if (TrojanLinkCodec.isValidPin(normalizedPin)) normalizedPin else {
            if (normalizedPin.isNotEmpty()) {
                AppLogStore.warn("Xray", "Ignoring malformed certificate pin (not 64 hex chars)")
            }
            ""
        }
        val rawSni = exitNode?.sni?.ifBlank { effectiveSni } ?: effectiveSni
        val cleanSni = rawSni.trim().lowercase().takeIf { TrojanLinkCodec.isValidSni(it) }
            ?: targetHost.trim().lowercase().takeIf { TrojanLinkCodec.isValidSni(it) }
            ?: "www.cloudflare.com"

        val root = JSONObject()

        root.put(
            "log",
            JSONObject().apply {
                put("loglevel", settings.logLevel.xrayValue)
            }
        )

        root.put(
            "stats",
            JSONObject()
        )

        root.put(
            "api",
            JSONObject().apply {
                put("tag", "api")
                put("services", JSONArray().put("StatsService"))
            }
        )

        root.put(
            "policy",
            JSONObject().apply {
                put(
                    "system",
                    JSONObject().apply {
                        put("statsInboundUplink", true)
                        put("statsInboundDownlink", true)
                        put("statsOutboundUplink", true)
                        put("statsOutboundDownlink", true)
                    }
                )
            }
        )

        // DNS configuration
        val dnsServers = JSONArray()
        if (settings.fakeDnsEnabled) {
            dnsServers.put("fakedns")
        }
        val remoteDns = settings.remoteDns.trim()
            .takeIf { TrojanLinkCodec.isValidHost(it) } ?: "1.1.1.1"
        dnsServers.put(remoteDns)
        if (remoteDns != "8.8.8.8") dnsServers.put("8.8.8.8")
        root.put(
            "dns",
            JSONObject().apply {
                put("servers", dnsServers)
                put("queryStrategy", if (settings.ipv6Enabled) "UseIP" else "UseIPv4")
            }
        )

        if (settings.fakeDnsEnabled) {
            root.put(
                "fakedns",
                JSONArray().put(
                    JSONObject().apply {
                        put("ipPool", "198.18.0.0/15")
                        put("poolSize", 65535)
                    }
                )
            )
        }

        // Local SOCKS5 inbound consumed by hev-socks5-tunnel
        val sniffingDest = JSONArray().put("http").put("tls").put("quic")
        if (settings.fakeDnsEnabled) sniffingDest.put("fakedns")

        val inbounds = JSONArray()
        inbounds.put(
            JSONObject().apply {
                put("tag", "socks")
                put("port", LOCAL_SOCKS_PORT)
                put("listen", "127.0.0.1")
                put("protocol", "socks")
                put(
                    "settings",
                    JSONObject().apply {
                        put("auth", "noauth")
                        put("udp", true)
                    }
                )
                put(
                    "sniffing",
                    JSONObject().apply {
                        put("enabled", settings.sniffingEnabled)
                        put("destOverride", sniffingDest)
                    }
                )
            }
        )
        inbounds.put(
            JSONObject().apply {
                put("tag", "api-in")
                put("port", LOCAL_API_PORT)
                put("listen", "127.0.0.1")
                put("protocol", "dokodemo-door")
                put("settings", JSONObject().put("address", "127.0.0.1"))
            }
        )
        root.put("inbounds", inbounds)

        // Exact Trojan outbound with user-typed custom SNI independent of server IP
        val tlsSettings = JSONObject().apply {
            put("serverName", cleanSni)
            // NEVER true: current Xray-core rejects allowInsecure=true at load.
            // Pin present => pinnedPeerCertSha256 enforces the cert; no pin =>
            // normal verified TLS (TOFU pin capture happens before start when
            // the user asked for allow-insecure, see SniMeshVpnService).
            put("allowInsecure", false)
            put(
                "fingerprint",
                effectiveFingerprint.trim().lowercase()
                    .takeIf { it in setOf("chrome", "firefox", "ios", "random") } ?: "chrome"
            )
            put("alpn", JSONArray().put("h2").put("http/1.1"))
            if (cleanPin.isNotEmpty()) {
                put("pinnedPeerCertSha256", cleanPin)
            }
        }
        if ((effectiveAllowInsecure || exitNode?.allowInsecure == true) && cleanPin.isEmpty()) {
            AppLogStore.warn(
                "Xray",
                "allowInsecure requested but current Xray-core removed it; " +
                    "using verified TLS (pin the server cert to connect to a self-signed hub)"
            )
        }

        val proxyOutbound = JSONObject().apply {
            put("tag", "proxy")
            put("protocol", "trojan")
            put(
                "settings",
                JSONObject().apply {
                    put(
                        "servers",
                        JSONArray().put(
                            JSONObject().apply {
                                put("address", targetHost)
                                put("port", targetPort)
                                put("password", targetPassword)
                            }
                        )
                    )
                }
            )
            put(
                "streamSettings",
                JSONObject().apply {
                    put("network", "tcp")
                    put("security", "tls")
                    put("tlsSettings", tlsSettings)
                }
            )
        }

        val outbounds = JSONArray()
            .put(proxyOutbound)
            .put(
                JSONObject().apply {
                    put("tag", "direct")
                    put("protocol", "freedom")
                    put(
                        "settings",
                        JSONObject().put(
                            "domainStrategy",
                            if (settings.ipv6Enabled) "UseIP" else "UseIPv4"
                        )
                    )
                }
            )
            .put(
                JSONObject().apply {
                    put("tag", "block")
                    put("protocol", "blackhole")
                }
            )
        root.put("outbounds", outbounds)

        // Routing rules
        val rules = JSONArray()
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("api-in"))
                put("outboundTag", "api")
            }
        )
        // Always route mesh subnet through Trojan hub tunnel
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("ip", JSONArray().put(MESH_SUBNET_CIDR))
                put("outboundTag", "proxy")
            }
        )
        if (settings.splitTunnelEnabled) {
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put(
                        "ip",
                        JSONArray()
                            .put("127.0.0.0/8")
                            .put("10.0.0.0/8")
                            .put("172.16.0.0/12")
                            .put("192.168.0.0/16")
                            .put("169.254.0.0/16")
                            .put("::1/128")
                            .put("fc00::/7")
                            .put("fe80::/10")
                    )
                    put("outboundTag", "direct")
                }
            )
        }
        // Fallback all remaining traffic to Trojan proxy
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("network", "tcp,udp")
                put("outboundTag", "proxy")
            }
        )

        root.put(
            "routing",
            JSONObject().apply {
                put("domainStrategy", "IPIfNonMatch")
                put("rules", rules)
            }
        )

        return root.toString(2)
    }

    /**
     * Generates Server mode Xray-core JSON config (NO TUN):
     * - Trojan inbound on user-chosen port (default 8443)
     * - Self-signed TLS certificate accepting any SNI sent by client
     * - Fallback to local HTTP server returning a harmless website
     * - Freedom outbound (optionally blocks non-mesh exit traffic)
     */
    fun buildServerConfig(
        listenPort: Int,
        fallbackHttpPort: Int,
        password: String,
        certPath: String,
        keyPath: String,
        meshPeers: List<MeshNode>,
        allowExitTraffic: Boolean,
        logLevel: String,
        allowLanAccess: Boolean = false
    ): String {
        val root = JSONObject()

        root.put("log", JSONObject().put("loglevel", logLevel))
        root.put("stats", JSONObject())
        root.put(
            "api",
            JSONObject().apply {
                put("tag", "api")
                put("services", JSONArray().put("StatsService"))
            }
        )
        root.put(
            "policy",
            JSONObject().apply {
                put(
                    "levels",
                    JSONObject().put(
                        "0",
                        JSONObject().apply {
                            put("statsUserUplink", true)
                            put("statsUserDownlink", true)
                        }
                    )
                )
                put(
                    "system",
                    JSONObject().apply {
                        put("statsInboundUplink", true)
                        put("statsInboundDownlink", true)
                        put("statsOutboundUplink", true)
                        put("statsOutboundDownlink", true)
                    }
                )
            }
        )

        val clients = JSONArray()
        clients.put(
            JSONObject().apply {
                put("password", password)
                put("email", "hub-default@snimesh")
                put("level", 0)
            }
        )
        // Imported mesh peers are NOT authorized clients of this server;
        // only our own shared password is. (meshPeers kept for routing metadata.)

        val inbounds = JSONArray()
        inbounds.put(
            JSONObject().apply {
                put("tag", "trojan-server")
                put("listen", "::") // dual-stack: IPv6 direct (CGNAT bypass) + IPv4
                put("port", listenPort)
                put("protocol", "trojan")
                put(
                    "settings",
                    JSONObject().apply {
                        put("clients", clients)
                        put(
                            "fallbacks",
                            JSONArray().put(
                                JSONObject().apply {
                                    put("dest", "127.0.0.1:$fallbackHttpPort")
                                }
                            )
                        )
                    }
                )
                put(
                    "streamSettings",
                    JSONObject().apply {
                        put("network", "tcp")
                        put("security", "tls")
                        put(
                            "tlsSettings",
                            JSONObject().apply {
                                put("alpn", JSONArray().put("h2").put("http/1.1"))
                                put("rejectUnknownSni", false)
                                put(
                                    "certificates",
                                    JSONArray().put(
                                        JSONObject().apply {
                                            put("certificateFile", certPath)
                                            put("keyFile", keyPath)
                                        }
                                    )
                                )
                            }
                        )
                    }
                )
            }
        )
        inbounds.put(
            JSONObject().apply {
                put("tag", "api-in")
                put("port", LOCAL_API_PORT)
                put("listen", "127.0.0.1")
                put("protocol", "dokodemo-door")
                put("settings", JSONObject().put("address", "127.0.0.1"))
            }
        )
        root.put("inbounds", inbounds)

        val outbounds = JSONArray()
            .put(
                JSONObject().apply {
                    put("tag", "direct")
                    put("protocol", "freedom")
                    put("settings", JSONObject().put("domainStrategy", "UseIP"))
                }
            )
            .put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        root.put("outbounds", outbounds)

        val rules = JSONArray()
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("api-in"))
                put("outboundTag", "api")
            }
        )
        // Mesh subnet first (it is inside 10.0.0.0/8, so it must precede the
        // private-range block below).
        rules.put(
            JSONObject().apply {
                put("type", "field")
                put("inboundTag", JSONArray().put("trojan-server"))
                put("ip", JSONArray().put(MESH_SUBNET_CIDR))
                put("outboundTag", "direct")
            }
        )
        if (!allowExitTraffic) {
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("trojan-server"))
                    put("network", "tcp,udp")
                    put("outboundTag", "block")
                }
            )
        } else if (!allowLanAccess) {
            // LAN-pivot / SSRF guard: exit clients get the internet, never the
            // hub's home network, loopback or reserved ranges. Only an
            // explicit user setting (allowLanAccess) lifts this.
            val privateIps = JSONArray()
            PRIVATE_RESERVED_CIDRS.forEach { privateIps.put(it) }
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("trojan-server"))
                    put("ip", privateIps)
                    put("outboundTag", "block")
                }
            )
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("inboundTag", JSONArray().put("trojan-server"))
                    put("network", "tcp,udp")
                    put("outboundTag", "direct")
                }
            )
        }
        // IPIfNonMatch: domain targets are resolved before IP rules apply, so
        // a domain resolving to a private address cannot bypass the block.
        root.put(
            "routing",
            JSONObject().apply {
                put("domainStrategy", "IPIfNonMatch")
                put("rules", rules)
            }
        )

        return root.toString(2)
    }
}
