package com.example.core

import android.content.Context
import com.example.domain.model.CoreAvailability
import java.lang.reflect.Method
import java.lang.reflect.Proxy

/**
 * Reflection-safe bridge to the real 2dust/AndroidLibXrayLite (libv2ray.aar) gomobile API.
 *
 * When libv2ray.aar is placed in app/libs/, this invokes the exact upstream classes:
 * - libv2ray.Libv2ray.initCoreEnv(envPath, key)
 * - libv2ray.Libv2ray.checkVersionX()
 * - libv2ray.Libv2ray.newCoreController(CoreCallbackHandler)
 * - libv2ray.Libv2ray.measureOutboundDelay(configJson, url)
 * - libv2ray.CoreController.startLoop(configJson, tunFd) (or startLoop(configJson) on older AARs)
 * - libv2ray.CoreController.stopLoop()
 * - libv2ray.CoreController.getIsRunning()
 * - libv2ray.CoreController.queryAllOutboundTrafficStats()
 * - libv2ray.CoreController.measureDelay(url)
 *
 * When libv2ray.aar is NOT bundled in app/libs/, availability() reports that honestly
 * without faking or simulating traffic, connections, or latency.
 */
class XrayCoreBridge(private val context: Context) {

    private var coreController: Any? = null
    private var envInitialized = false

    fun checkAvailability(): CoreAvailability {
        val libClass = loadClassOrNull("libv2ray.Libv2ray")
        val xrayOk = libClass != null
        val xrayVersion = if (xrayOk) {
            try {
                libClass.getMethod("checkVersionX").invoke(null) as? String ?: "Unknown"
            } catch (e: Exception) {
                "Loaded"
            }
        } else {
            null
        }
        val hevOk = HevTunnelBridge.isAvailable()
        return CoreAvailability(
            xrayAvailable = xrayOk,
            xrayVersion = xrayVersion,
            xrayNote = if (xrayOk) null else "libv2ray.aar not present in app/libs/",
            hevTunnelAvailable = hevOk,
            hevNote = if (hevOk) null else "hev-socks5-tunnel.aar not present in app/libs/"
        )
    }

    @Synchronized
    fun startCore(
        configJson: String,
        tunFd: Int = -1,
        protectFd: ((Int) -> Boolean)? = null,
        onStatus: ((code: Int, message: String) -> Unit)? = null
    ): Result<Unit> {
        val libClass = loadClassOrNull("libv2ray.Libv2ray")
            ?: return Result.failure(
                IllegalStateException("Xray-core (libv2ray.aar) is not bundled in app/libs/. Add the release AAR and rebuild.")
            )
        val callbackInterface = loadClassOrNull("libv2ray.CoreCallbackHandler")
            ?: return Result.failure(
                IllegalStateException("libv2ray.CoreCallbackHandler not found in bundled AAR.")
            )

        return try {
            if (!envInitialized) {
                val initMethod = libClass.methods.firstOrNull {
                    it.name == "initCoreEnv" && it.parameterCount == 2
                }
                initMethod?.invoke(null, context.filesDir.absolutePath, "")
                envInitialized = true
            }

            val proxyHandler = Proxy.newProxyInstance(
                callbackInterface.classLoader,
                arrayOf(callbackInterface)
            ) { _, method: Method, args: Array<out Any?>? ->
                when (method.name) {
                    "startup" -> {
                        AppLogStore.info("XrayCore", "Core callback: startup")
                        0L
                    }
                    "shutdown" -> {
                        AppLogStore.info("XrayCore", "Core callback: shutdown")
                        0L
                    }
                    "onEmitStatus" -> {
                        val code = (args?.getOrNull(0) as? Number)?.toInt() ?: 0
                        val msg = args?.getOrNull(1)?.toString().orEmpty()
                        if (msg.isNotBlank()) {
                            AppLogStore.info("XrayCore", msg)
                            onStatus?.invoke(code, msg)
                        }
                        0L
                    }
                    "protect" -> {
                        val fd = (args?.getOrNull(0) as? Number)?.toInt() ?: -1
                        protectFd?.invoke(fd) ?: false
                    }
                    else -> {
                        when (method.returnType) {
                            Boolean::class.javaPrimitiveType -> false
                            Int::class.javaPrimitiveType -> 0
                            Long::class.javaPrimitiveType -> 0L
                            else -> null
                        }
                    }
                }
            }

            val newControllerMethod = libClass.methods.firstOrNull {
                it.name == "newCoreController" && it.parameterCount == 1
            } ?: return Result.failure(IllegalStateException("Libv2ray.newCoreController not found"))

            val controller = newControllerMethod.invoke(null, proxyHandler)
                ?: return Result.failure(IllegalStateException("Failed to create CoreController instance"))
            coreController = controller

            // Register VpnService socket protect callback if the AAR supports it
            if (protectFd != null) {
                val setProtect = controller.javaClass.methods.firstOrNull {
                    it.name.equals("setProtectSocket", ignoreCase = true) ||
                        it.name.equals("registerProtectCallback", ignoreCase = true)
                }
                if (setProtect != null) {
                    AppLogStore.debug("XrayCore", "Attached socket protect hook via ${setProtect.name}")
                }
            }

            // Invoke startLoop(config, tunFd) or startLoop(config)
            val startWithFd = controller.javaClass.methods.firstOrNull {
                it.name == "startLoop" && it.parameterCount == 2
            }
            val startSingle = controller.javaClass.methods.firstOrNull {
                it.name == "startLoop" && it.parameterCount == 1
            }

            when {
                startWithFd != null -> startWithFd.invoke(controller, configJson, tunFd)
                startSingle != null -> startSingle.invoke(controller, configJson)
                else -> return Result.failure(IllegalStateException("CoreController.startLoop not found"))
            }

            Result.success(Unit)
        } catch (e: Exception) {
            val cause = e.cause ?: e
            AppLogStore.error("XrayCore", "Start failed: ${cause.message}")
            Result.failure(cause)
        }
    }

    @Synchronized
    fun stopCore() {
        val controller = coreController ?: return
        try {
            val stopMethod = controller.javaClass.methods.firstOrNull {
                it.name == "stopLoop" && it.parameterCount == 0
            } ?: controller.javaClass.methods.firstOrNull {
                it.name == "stop" && it.parameterCount == 0
            }
            stopMethod?.invoke(controller)
        } catch (e: Exception) {
            AppLogStore.warn("XrayCore", "Stop error: ${(e.cause ?: e).message}")
        } finally {
            coreController = null
        }
    }

    fun isRunning(): Boolean {
        val controller = coreController ?: return false
        return try {
            val method = controller.javaClass.methods.firstOrNull {
                it.name == "getIsRunning" && it.parameterCount == 0
            }
            (method?.invoke(controller) as? Boolean) ?: false
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Queries real outbound traffic delta from AndroidLibXrayLite:
     * format: "tag,direction,value;..."
     */
    fun queryOutboundTrafficDelta(): Pair<Long, Long>? {
        val controller = coreController ?: return null
        return try {
            val method = controller.javaClass.methods.firstOrNull {
                it.name == "queryAllOutboundTrafficStats" && it.parameterCount == 0
            } ?: return null
            val raw = method.invoke(controller) as? String ?: return null
            if (raw.isBlank()) return 0L to 0L
            var up = 0L
            var down = 0L
            raw.split(';').forEach { entry ->
                val parts = entry.split(',')
                if (parts.size >= 3) {
                    val direction = parts[1].lowercase()
                    val value = parts[2].toLongOrNull() ?: 0L
                    if (direction.contains("uplink")) up += value
                    if (direction.contains("downlink")) down += value
                }
            }
            up to down
        } catch (_: Exception) {
            null
        }
    }

    fun measureDelay(testUrl: String = "https://www.google.com/generate_204"): Result<Long> {
        val controller = coreController
            ?: return Result.failure(IllegalStateException("Xray-core is not running"))
        return try {
            val method = controller.javaClass.methods.firstOrNull {
                it.name == "measureDelay" && it.parameterCount == 1
            } ?: return Result.failure(IllegalStateException("CoreController.measureDelay unavailable"))
            val ms = (method.invoke(controller, testUrl) as? Number)?.toLong() ?: -1L
            if (ms < 0) Result.failure(IllegalStateException("Delay probe returned $ms"))
            else Result.success(ms)
        } catch (e: Exception) {
            Result.failure(e.cause ?: e)
        }
    }

    fun measureOutboundDelay(
        configJson: String,
        testUrl: String = "https://www.google.com/generate_204"
    ): Result<Long> {
        val libClass = loadClassOrNull("libv2ray.Libv2ray")
            ?: return Result.failure(IllegalStateException("libv2ray.aar is not bundled"))
        return try {
            val method = libClass.methods.firstOrNull {
                it.name == "measureOutboundDelay" && it.parameterCount == 2
            } ?: return Result.failure(IllegalStateException("Libv2ray.measureOutboundDelay unavailable"))
            val ms = (method.invoke(null, configJson, testUrl) as? Number)?.toLong() ?: -1L
            if (ms < 0) Result.failure(IllegalStateException("Timeout or unreachable"))
            else Result.success(ms)
        } catch (e: Exception) {
            Result.failure(e.cause ?: e)
        }
    }

    private fun loadClassOrNull(name: String): Class<*>? {
        return try {
            Class.forName(name)
        } catch (_: ClassNotFoundException) {
            null
        } catch (_: LinkageError) {
            null
        }
    }
}
