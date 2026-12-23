package io.github.i7m7r8.snimesh.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * Lightweight local HTTP/1.1 server bound strictly to 127.0.0.1 for Trojan server fallback.
 * Active probes hitting the server without a valid Trojan password see a harmless static web page.
 */
class FallbackHttpServer {

    private var serverSocket: ServerSocket? = null
    private var serverJob: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    var isRunning: Boolean = false
        private set

    fun start(port: Int): Result<Unit> {
        stop()
        return try {
            val socket = ServerSocket(port, 32, InetAddress.getByName("127.0.0.1"))
            serverSocket = socket
            isRunning = true
            AppLogStore.info("FallbackHTTP", "Listening on 127.0.0.1:$port")

            serverJob = scope.launch {
                while (isActive && !socket.isClosed) {
                    try {
                        val client = socket.accept()
                        launch { handleClient(client) }
                    } catch (_: Exception) {
                        if (!socket.isClosed) {
                            AppLogStore.debug("FallbackHTTP", "Accept interrupted")
                        }
                    }
                }
            }
            Result.success(Unit)
        } catch (e: Exception) {
            isRunning = false
            AppLogStore.error("FallbackHTTP", "Failed to bind port $port: ${e.message}")
            Result.failure(e)
        }
    }

    private fun handleClient(socket: Socket) {
        // Never let a stalled/reset probe kill the process: an uncaught
        // exception in this launch (e.g. SocketTimeoutException when a
        // wrong-password Trojan stream sends no blank line) would crash
        // the app and the Xray server with it.
        try {
        socket.use { s ->
            s.soTimeout = 4000
            val reader = BufferedReader(InputStreamReader(s.getInputStream()))
            // Consume request line and headers safely
            var lineCount = 0
            try {
                while (lineCount < 64) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) break
                    lineCount++
                }
            } catch (_: Exception) {
                // Stalled/binary probe: still answer with the decoy page.
            }
            val body = STATIC_HTML.toByteArray(Charsets.UTF_8)
            val responseHeader = buildString {
                append("HTTP/1.1 200 OK\r\n")
                append("Content-Type: text/html; charset=utf-8\r\n")
                append("Content-Length: ${body.size}\r\n")
                append("Connection: close\r\n")
                append("Cache-Control: no-store\r\n")
                append("\r\n")
            }.toByteArray(Charsets.US_ASCII)

            val out = s.getOutputStream()
            out.write(responseHeader)
            out.write(body)
            out.flush()
        }
        } catch (e: Exception) {
            AppLogStore.debug("FallbackHTTP", "Client closed: ${e.message}")
        }
    }

    fun stop() {
        isRunning = false
        serverJob?.cancel()
        serverJob = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
    }

    companion object {
        private val STATIC_HTML = """
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width,initial-scale=1">
              <title>Welcome</title>
              <style>
                body{font-family:system-ui,sans-serif;background:#f7faf9;color:#1b2b25;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
                .card{background:#fff;border:1px solid #d9e6df;border-radius:16px;padding:32px 40px;max-width:420px;box-shadow:0 8px 24px rgba(0,0,0,.05)}
                h1{font-size:20px;margin:0 0 8px}p{font-size:14px;color:#4f665d;margin:0;line-height:1.5}
              </style>
            </head>
            <body>
              <div class="card">
                <h1>Service Online</h1>
                <p>This endpoint is operating normally. No public directory listing is available.</p>
              </div>
            </body>
            </html>
        """.trimIndent()
    }
}
