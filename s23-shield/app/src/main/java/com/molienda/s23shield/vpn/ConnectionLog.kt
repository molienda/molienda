package com.molienda.s23shield.vpn

import android.os.Handler
import android.os.Looper
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

enum class Verdict { ALLOWED, BLOCKED_THREAT, BLOCKED_APP, FAILED }

data class LogEntry(
    val time: Long,
    val uid: Int,
    val app: String,
    val packageName: String?,
    val domain: String,
    val qtype: String,
    val verdict: Verdict,
    val reason: String?,
)

/** In-memory record of recent connections (DNS lookups) seen by the shield. */
object ConnectionLog {
    private const val MAX = 2000
    private val entries = ArrayDeque<LogEntry>()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val main = Handler(Looper.getMainLooper())
    private var pending = false

    val checked = AtomicLong()
    val blocked = AtomicLong()

    fun add(e: LogEntry) {
        checked.incrementAndGet()
        if (e.verdict == Verdict.BLOCKED_APP || e.verdict == Verdict.BLOCKED_THREAT) blocked.incrementAndGet()
        synchronized(entries) {
            entries.addFirst(e)
            while (entries.size > MAX) entries.removeLast()
            if (pending) return
            pending = true
        }
        // Coalesce UI updates
        main.postDelayed({
            synchronized(entries) { pending = false }
            listeners.forEach { it() }
        }, 400)
    }

    fun snapshot(): List<LogEntry> = synchronized(entries) { entries.toList() }

    fun clear() {
        synchronized(entries) { entries.clear() }
        listeners.forEach { it() }
    }

    fun addListener(l: () -> Unit) { listeners.add(l) }
    fun removeListener(l: () -> Unit) { listeners.remove(l) }
}
