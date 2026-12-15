package com.molienda.s23shield

import android.content.Context
import android.content.SharedPreferences

/** Small wrapper around SharedPreferences for everything the app remembers. */
object Prefs {
    private fun sp(c: Context): SharedPreferences =
        c.applicationContext.getSharedPreferences("shield", Context.MODE_PRIVATE)

    private fun getSet(c: Context, key: String): Set<String> =
        sp(c).getStringSet(key, null)?.toSet() ?: emptySet()

    private fun putSet(c: Context, key: String, value: Set<String>) =
        sp(c).edit().putStringSet(key, HashSet(value)).apply()

    // ---- Per-app firewall ----
    fun blockedApps(c: Context): Set<String> = getSet(c, "blocked_apps")
    fun setAppBlocked(c: Context, pkg: String, blocked: Boolean) {
        val s = blockedApps(c).toMutableSet()
        if (blocked) s.add(pkg) else s.remove(pkg)
        putSet(c, "blocked_apps", s)
    }

    // ---- Custom domain rules ----
    fun customBlocked(c: Context): Set<String> = getSet(c, "custom_blocked")
    fun customAllowed(c: Context): Set<String> = getSet(c, "custom_allowed")
    fun setCustomBlocked(c: Context, s: Set<String>) = putSet(c, "custom_blocked", s)
    fun setCustomAllowed(c: Context, s: Set<String>) = putSet(c, "custom_allowed", s)

    // ---- Threat-intel sources ----
    fun isSourceEnabled(c: Context, id: String, default: Boolean): Boolean =
        sp(c).getBoolean("src_on_$id", default)
    fun setSourceEnabled(c: Context, id: String, on: Boolean) =
        sp(c).edit().putBoolean("src_on_$id", on).apply()
    fun sourceUpdated(c: Context, id: String): Long = sp(c).getLong("src_upd_$id", 0L)
    fun sourceCount(c: Context, id: String): Int = sp(c).getInt("src_cnt_$id", 0)
    fun setSourceStatus(c: Context, id: String, time: Long, count: Int) =
        sp(c).edit().putLong("src_upd_$id", time).putInt("src_cnt_$id", count).apply()

    // ---- Upstream DNS (Quad9 also blocks known-malicious domains itself) ----
    fun upstreamDns(c: Context): List<String> =
        (sp(c).getString("upstream", null) ?: "9.9.9.9,149.112.112.112")
            .split(',').map { it.trim() }.filter { it.isNotEmpty() }

    // ---- Shield state ----
    fun shieldWanted(c: Context) = sp(c).getBoolean("shield_wanted", false)
    fun setShieldWanted(c: Context, v: Boolean) = sp(c).edit().putBoolean("shield_wanted", v).apply()

    // "Block connections without VPN" (lockdown) breaks a DNS-only VPN: remember if seen.
    fun lockdownDetected(c: Context) = sp(c).getBoolean("lockdown", false)
    fun setLockdownDetected(c: Context, v: Boolean) = sp(c).edit().putBoolean("lockdown", v).apply()

    // ---- Audit memory ----
    fun lastScore(c: Context): Int = sp(c).getInt("last_score", -1)
    fun lastScanTime(c: Context): Long = sp(c).getLong("last_scan", 0L)
    fun setLastScan(c: Context, score: Int) =
        sp(c).edit().putInt("last_score", score).putLong("last_scan", System.currentTimeMillis()).apply()
    fun knownIssues(c: Context): Set<String> = getSet(c, "known_issues")
    fun setKnownIssues(c: Context, s: Set<String>) = putSet(c, "known_issues", s)
    fun knownPackages(c: Context): Set<String> = getSet(c, "known_pkgs")
    fun setKnownPackages(c: Context, s: Set<String>) = putSet(c, "known_pkgs", s)

    // ---- Lifetime counters ----
    fun totalBlocked(c: Context): Long = sp(c).getLong("total_blocked", 0L)
    fun addBlocked(c: Context, n: Long) =
        sp(c).edit().putLong("total_blocked", totalBlocked(c) + n).apply()
}
