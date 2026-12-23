package io.github.i7m7r8.snimesh.core

import io.github.i7m7r8.snimesh.domain.model.LogEntry
import io.github.i7m7r8.snimesh.domain.model.LogLevel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

object AppLogStore {
    private const val MAX_ENTRIES = 800
    private val idGen = AtomicLong(1)

    private val _logs = MutableStateFlow<List<LogEntry>>(emptyList())
    val logs: StateFlow<List<LogEntry>> = _logs.asStateFlow()

    @Volatile private var lastKey: String = ""
    @Volatile private var lastAtMs: Long = 0L

    fun append(level: LogLevel, tag: String, message: String) {
        // Collapse identical repeats within 10s (STUN/reachability spam).
        val key = "$tag|${message.trim()}"
        val now = System.currentTimeMillis()
        if (key == lastKey && now - lastAtMs < 10_000L) return
        lastKey = key
        lastAtMs = now
        val entry = LogEntry(
            id = idGen.getAndIncrement(),
            timestampMs = System.currentTimeMillis(),
            level = level,
            tag = tag,
            message = message.trim()
        )
        _logs.update { current ->
            val next = current + entry
            if (next.size > MAX_ENTRIES) next.takeLast(MAX_ENTRIES) else next
        }
    }

    fun debug(tag: String, message: String) = append(LogLevel.DEBUG, tag, message)
    fun info(tag: String, message: String) = append(LogLevel.INFO, tag, message)
    fun warn(tag: String, message: String) = append(LogLevel.WARNING, tag, message)
    fun error(tag: String, message: String) = append(LogLevel.ERROR, tag, message)

    fun clear() {
        _logs.value = emptyList()
    }
}
