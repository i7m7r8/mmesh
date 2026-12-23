package com.example.core

import com.example.domain.model.AppSettings
import com.example.domain.model.ClientProfile
import com.example.domain.model.MeshNode
import org.json.JSONArray
import org.json.JSONObject

/**
 * Generates real Xray-core JSON configurations for both Client and Server modes.
 * Supports custom SNI completely independent of server IP, certificate SHA-256 pinning,
 * uTLS fingerprint selection, FakeDNS, sniffing, split-tunneling, IPv6, Trojan fallback
 * to the local HTTP server, and mesh subnet (10.66.0.0/24) routing.
 */
object XrayConfigBuilder {

    const val LOCAL_SOCKS_PORT = 10808
    const val LOCAL_HTTP_PORT = 10809
    const val LOCAL_API_PORT = 10085
    const val MESH_SUBNET_CIDR = "10.66.0.0/24"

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
        val cleanPin = effectivePin.replace(":", "").trim().lowercase()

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
        val remoteDns = settings.remoteDns.trim().ifBlank { "1.1.1.1" }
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
            put("serverName", effectiveSni)
            put("allowInsecure", effectiveAllowInsecure)
            put("fingerprint", effectiveFingerprint)
            put("alpn", JSONArray().put("h2").put("http/1.1"))
            if (cleanPin.isNotBlank()) {
                put("pinnedPeerCertSha256", cleanPin)
            }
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
        logLevel: String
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
        meshPeers.forEach { peer ->
            if (peer.password.isNotBlank() && peer.password != password) {
                clients.put(
                    JSONObject().apply {
                        put("password", peer.password)
                        put("email", "${peer.virtualIp}@${peer.name}")
                        put("level", 0)
                    }
                )
            }
        }

        val inbounds = JSONArray()
        inbounds.put(
            JSONObject().apply {
                put("tag", "trojan-server")
                put("listen", "0.0.0.0")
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
                                put("alpn", JSONArray().put("http/1.1"))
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
            .put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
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
        if (!allowExitTraffic) {
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("ip", JSONArray().put(MESH_SUBNET_CIDR))
                    put("outboundTag", "direct")
                }
            )
            rules.put(
                JSONObject().apply {
                    put("type", "field")
                    put("network", "tcp,udp")
                    put("outboundTag", "block")
                }
            )
        }
        root.put("routing", JSONObject().put("rules", rules))

        return root.toString(2)
    }
}
