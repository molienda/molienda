package com.molienda.s23shield.vpn

import android.content.Context
import java.io.File
import java.io.FileWriter
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

enum class BlockCategory(val label: String) {
    THREAT("Spyware & malware"),
    TRACKER("Ads & trackers"),
    FIREWALL("App firewall"),
    CUSTOM("Your rules"),
}

data class BlockedEvent(
    val time: Long,
    val uid: Int,
    val app: String,
    val packageName: String?,
    val domain: String,
    val qtype: String,
    val listId: String?,
    val firewall: Boolean,
) {
    val category: BlockCategory
        get() = when {
            firewall -> BlockCategory.FIREWALL
            listId == BlocklistManager.CUSTOM -> BlockCategory.CUSTOM
            BlocklistManager.isHighThreat(listId) -> BlockCategory.THREAT
            else -> BlockCategory.TRACKER
        }

    val reason: String
        get() = if (firewall) "You blocked this app's internet in the Firewall tab"
        else "Listed in ${BlocklistManager.sourceName(listId)}"

    /** Stable key for grouping by app. */
    val appKey: String get() = packageName ?: app
}

/**
 * Permanent, on-device history of every blocked connection (survives restarts).
 * Stored as a small tab-separated file in the app's private storage; keeps the newest
 * [KEEP]..[MAX] events.
 */
object BlockHistory {
    private const val FILE = "blocked_history.tsv"
    private const val MAX = 60_000
    private const val KEEP = 50_000

    private val lock = Any()
    private var events: ArrayList<BlockedEvent>? = null
    private val io = Executors.newSingleThreadExecutor()

    /** Changes whenever the history changes, so screens know when to refresh. */
    @Volatile var version = 0L
        private set

    private fun file(c: Context) = File(c.applicationContext.filesDir, FILE)
    private fun clean(s: String) = s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')

    private fun encode(e: BlockedEvent): String = listOf(
        e.time.toString(), e.uid.toString(), clean(e.app), e.packageName ?: "", clean(e.domain),
        e.qtype, e.listId ?: "", if (e.firewall) "1" else "0"
    ).joinToString("\t")

    private fun decode(l: String): BlockedEvent? {
        val p = l.split('\t')
        if (p.size < 8) return null
        return try {
            BlockedEvent(
                p[0].toLong(), p[1].toInt(), p[2], p[3].ifEmpty { null }, p[4], p[5],
                p[6].ifEmpty { null }, p[7] == "1"
            )
        } catch (_: Exception) { null }
    }

    private fun loadLocked(c: Context): ArrayList<BlockedEvent> {
        events?.let { return it }
        val list = ArrayList<BlockedEvent>()
        val f = file(c)
        if (f.exists()) {
            try {
                f.bufferedReader().useLines { lines -> lines.forEach { l -> decode(l)?.let { list.add(it) } } }
            } catch (_: IOException) {
            }
        }
        events = list
        return list
    }

    private fun rewrite(c: Context, list: List<BlockedEvent>) {
        val tmp = File(c.applicationContext.filesDir, "$FILE.tmp")
        tmp.bufferedWriter().use { w -> list.forEach { w.write(encode(it)); w.newLine() } }
        tmp.renameTo(file(c))
    }

    /** Records a blocked connection. Cheap for the caller: the disk write happens on a background thread. */
    fun record(c: Context, e: BlockedEvent) {
        val app = c.applicationContext
        io.execute {
            synchronized(lock) {
                val list = loadLocked(app)
                list.add(e)
                try {
                    if (list.size > MAX) {
                        val keep = ArrayList(list.subList(list.size - KEEP, list.size))
                        list.clear()
                        list.addAll(keep)
                        rewrite(app, list)
                    } else {
                        FileWriter(file(app), true).use { it.write(encode(e)); it.write("\n") }
                    }
                } catch (_: IOException) {
                }
                version++
            }
        }
    }

    /** Copy of the whole history, oldest first. Call off the main thread (first call reads the file). */
    fun snapshot(c: Context): List<BlockedEvent> = synchronized(lock) { ArrayList(loadLocked(c.applicationContext)) }

    fun clear(c: Context) {
        val app = c.applicationContext
        io.execute {
            synchronized(lock) {
                events = ArrayList()
                file(app).delete()
                version++
            }
        }
    }

    private fun csv(s: String): String =
        if (s.any { it == ',' || it == '"' || it == '\n' }) "\"" + s.replace("\"", "\"\"") + "\"" else s

    /** Writes [list] as a CSV file in the app's cache, for sharing. Call off the main thread. */
    fun exportCsv(c: Context, list: List<BlockedEvent>): File {
        val dir = File(c.cacheDir, "exports").apply { mkdirs() }
        val f = File(dir, "s23shield-blocked.csv")
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        f.bufferedWriter().use { w ->
            w.write("time,app,package,domain,category,reason,query_type\n")
            for (e in list) {
                w.write(
                    listOf(
                        fmt.format(Date(e.time)), e.app, e.packageName ?: "", e.domain,
                        e.category.label, e.reason, e.qtype
                    ).joinToString(",") { csv(it) }
                )
                w.write("\n")
            }
        }
        return f
    }
}
