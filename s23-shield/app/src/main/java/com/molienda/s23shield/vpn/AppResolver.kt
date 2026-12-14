package com.molienda.s23shield.vpn

import android.content.Context
import android.os.Process
import java.util.concurrent.ConcurrentHashMap

/** Maps Linux UIDs to app names / package names (cached). */
object AppResolver {
    private val labels = ConcurrentHashMap<Int, Pair<String, String?>>()

    fun clear() = labels.clear()

    fun resolve(c: Context, uid: Int): Pair<String, String?> {
        if (uid < 0) return "Unknown app" to null
        labels[uid]?.let { return it }
        val r = when (uid) {
            0 -> "Root (system kernel)" to null
            Process.SYSTEM_UID -> "Android system" to "android"
            else -> {
                val pm = c.packageManager
                val pkgs = pm.getPackagesForUid(uid)
                if (pkgs.isNullOrEmpty()) "UID $uid" to null
                else {
                    val pkg = pkgs[0]
                    val label = try {
                        pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString()
                    } catch (_: Exception) { pkg }
                    (if (pkgs.size > 1) "$label (+${pkgs.size - 1} shared)" else label) to pkg
                }
            }
        }
        labels[uid] = r
        return r
    }

    fun packagesFor(c: Context, uid: Int): Array<String> =
        if (uid < 0) emptyArray() else c.packageManager.getPackagesForUid(uid) ?: emptyArray()
}
