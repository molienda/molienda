package com.molienda.s23shield.vpn

import android.content.Context
import com.molienda.s23shield.Prefs
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

data class BlockSource(
    val id: String,
    val name: String,
    val url: String,
    val description: String,
    val defaultOn: Boolean,
    /** Hits from these lists raise a high-priority alert. */
    val highThreat: Boolean,
)

/**
 * Holds the domain blocklists in memory and answers "should this domain be blocked?".
 * Lists are downloaded on demand from well-known public threat-intelligence feeds.
 */
object BlocklistManager {

    const val CUSTOM = "custom"

    val SOURCES = listOf(
        BlockSource(
            "stalkerware", "Stalkerware & spyware",
            "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts",
            "Servers used by commercial phone-spying apps (Echap stalkerware indicators)",
            defaultOn = true, highThreat = true
        ),
        BlockSource(
            "urlhaus", "Malware sites (URLhaus)",
            "https://urlhaus.abuse.ch/downloads/hostfile/",
            "Domains currently distributing malware (abuse.ch URLhaus)",
            defaultOn = true, highThreat = true
        ),
        BlockSource(
            "stevenblack", "Ads, trackers & malware",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            "Unified hosts list: adware, malware and tracking domains (StevenBlack)",
            defaultOn = true, highThreat = false
        ),
    )

    /** Package names of known stalkerware apps, from the same Echap project. */
    private const val STALKERWARE_IOC_URL =
        "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"

    @Volatile private var lists: Map<String, Set<String>> = emptyMap()
    @Volatile private var allowed: Set<String> = emptySet()
    @Volatile private var stalkerPkgs: Set<String> = emptySet()
    @Volatile var loaded = false
        private set

    private fun file(c: Context, id: String) = File(c.filesDir, "list_$id.txt")
    private fun pkgFile(c: Context) = File(c.filesDir, "stalkerware_packages.txt")

    fun totalDomains(): Int = lists.values.sumOf { it.size }

    /** (Re)loads enabled lists + custom rules from disk. Call off the main thread. */
    @Synchronized
    fun load(c: Context) {
        val m = HashMap<String, Set<String>>()
        for (s in SOURCES) {
            if (!Prefs.isSourceEnabled(c, s.id, s.defaultOn)) continue
            val f = file(c, s.id)
            if (!f.exists()) continue
            val set = HashSet<String>(maxOf(16, (f.length() / 24).toInt()))
            f.bufferedReader().useLines { lines -> lines.forEach { set.add(it) } }
            m[s.id] = set
        }
        m[CUSTOM] = Prefs.customBlocked(c).map { normalize(it) }.filter { it.isNotEmpty() }.toHashSet()
        allowed = Prefs.customAllowed(c).map { normalize(it) }.filter { it.isNotEmpty() }.toHashSet()
        lists = m
        val pf = pkgFile(c)
        stalkerPkgs = if (pf.exists()) pf.readLines().filter { it.isNotBlank() }.toHashSet() else emptySet()
        loaded = true
    }

    fun ensureLoaded(c: Context) { if (!loaded) load(c) }

    fun normalize(d: String): String =
        d.trim().lowercase().removePrefix("*.").trimEnd('.')

    /** Returns the id of the list that blocks [domain], or null if it's allowed. */
    fun match(domain: String): String? {
        var d = normalize(domain)
        if (d.isEmpty()) return null
        val al = allowed
        val ls = lists
        // Walk example: a.b.evil.com -> b.evil.com -> evil.com (never the bare TLD)
        var cur = d
        while (true) {
            if (cur in al) return null
            val i = cur.indexOf('.')
            if (i < 0) break
            cur = cur.substring(i + 1)
        }
        while (true) {
            for ((id, set) in ls) if (d in set) return id
            val i = d.indexOf('.')
            if (i < 0 || d.indexOf('.', i + 1) < 0) return null
            d = d.substring(i + 1)
        }
    }

    fun isKnownStalkerware(pkg: String): Boolean = pkg in stalkerPkgs

    fun sourceName(id: String?): String =
        if (id == CUSTOM) "your block list" else SOURCES.firstOrNull { it.id == id }?.name ?: "blocklist"

    fun isHighThreat(id: String?): Boolean = SOURCES.firstOrNull { it.id == id }?.highThreat == true

    /** Parses a hosts-file or plain-domain line. */
    fun parseLine(raw: String): String? {
        var line = raw
        val hash = line.indexOf('#')
        if (hash >= 0) line = line.substring(0, hash)
        line = line.trim()
        if (line.isEmpty()) return null
        val parts = line.split(Regex("\\s+"))
        val host = when {
            parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::" || parts[0] == "::1") -> parts[1]
            parts.size == 1 -> parts[0]
            else -> return null
        }
        val d = normalize(host)
        if (d.isEmpty() || !d.contains('.') || d == "localhost" || d == "localhost.localdomain" ||
            d == "local" || d == "0.0.0.0" || d.endsWith(".local") || d == "broadcasthost"
        ) return null
        if (!d.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }) return null
        return d
    }

    private fun fetch(url: String): HttpURLConnection {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 20_000
        conn.readTimeout = 60_000
        conn.setRequestProperty("User-Agent", "S23Shield/1.0")
        conn.instanceFollowRedirects = true
        if (conn.responseCode !in 200..299) {
            val code = conn.responseCode
            conn.disconnect()
            throw java.io.IOException("HTTP $code")
        }
        return conn
    }

    /** Downloads one source. Returns number of domains. Call off the main thread. */
    fun download(c: Context, s: BlockSource): Int {
        val conn = fetch(s.url)
        val tmp = File(c.filesDir, "list_${s.id}.tmp")
        var count = 0
        try {
            val seen = HashSet<String>()
            conn.inputStream.bufferedReader().useLines { lines ->
                tmp.bufferedWriter().use { w ->
                    lines.forEach { l ->
                        val d = parseLine(l)
                        if (d != null && seen.add(d)) {
                            w.write(d); w.newLine(); count++
                        }
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
        if (count == 0) { tmp.delete(); throw java.io.IOException("List was empty") }
        if (!tmp.renameTo(file(c, s.id))) throw java.io.IOException("Could not save list")
        Prefs.setSourceStatus(c, s.id, System.currentTimeMillis(), count)
        return count
    }

    /** Downloads the list of known stalkerware package names. */
    fun downloadStalkerwarePackages(c: Context): Int {
        val conn = fetch(STALKERWARE_IOC_URL)
        val pkgs = HashSet<String>()
        try {
            var inPackages = false
            var pkgIndent = -1
            val keyRe = Regex("^(\\s*)-?\\s*([A-Za-z_]+):\\s*(.*)$")
            val itemRe = Regex("^(\\s*)-\\s+['\"]?([A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+)['\"]?\\s*$")
            conn.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    val item = itemRe.find(line)
                    if (inPackages && item != null && item.groupValues[1].length >= pkgIndent) {
                        pkgs.add(item.groupValues[2])
                        return@forEach
                    }
                    val key = keyRe.find(line)
                    if (key != null) {
                        inPackages = key.groupValues[2] == "packages" && key.groupValues[3].isBlank()
                        pkgIndent = key.groupValues[1].length
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
        if (pkgs.isNotEmpty()) pkgFile(c).writeText(pkgs.sorted().joinToString("\n"))
        return pkgs.size
    }
}
