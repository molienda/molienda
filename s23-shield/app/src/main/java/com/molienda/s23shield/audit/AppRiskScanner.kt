package com.molienda.s23shield.audit

import android.Manifest
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import com.molienda.s23shield.vpn.BlocklistManager

enum class RiskLevel { LOW, MEDIUM, HIGH }

data class AppRisk(
    val packageName: String,
    val label: String,
    val score: Int,
    val level: RiskLevel,
    val reasons: List<String>,
    val sideloaded: Boolean,
    val installer: String?,
    val isSystem: Boolean,
    val hasInternet: Boolean,
    val uid: Int,
)

/** Scores installed apps for spyware-like behaviour using only on-device information. */
class AppRiskScanner(private val ctx: Context) {

    private val pm = ctx.packageManager
    private val appOps = ctx.getSystemService(AppOpsManager::class.java)

    private val trustedInstallers = setOf(
        "com.android.vending",                 // Google Play
        "com.sec.android.app.samsungapps",     // Galaxy Store
        "com.google.android.feedback",
        "com.samsung.android.app.omcagent",    // Samsung carrier/OMC preloads
        "com.facebook.system",                 // Meta App Installer, preloaded by Samsung
    )

    private val accessibilityPkgs: Set<String> by lazy { enabledComponentPkgs(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) }
    private val notifListenerPkgs: Set<String> by lazy { enabledComponentPkgs("enabled_notification_listeners") }
    private val adminPkgs: Set<String> by lazy {
        ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()
    }

    private fun enabledComponentPkgs(key: String): Set<String> =
        (Settings.Secure.getString(ctx.contentResolver, key) ?: "")
            .split(':')
            .mapNotNull { ComponentName.unflattenFromString(it)?.packageName }
            .toSet()

    fun installerOf(pkg: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
        else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)
    } catch (_: Exception) { null }

    private fun opAllowed(op: String, uid: Int, pkg: String): Boolean = try {
        appOps.unsafeCheckOpNoThrow(op, uid, pkg) == AppOpsManager.MODE_ALLOWED
    } catch (_: Exception) { false }

    private fun packageInfo(pkg: String): PackageInfo? = try {
        if (Build.VERSION.SDK_INT >= 33)
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        else @Suppress("DEPRECATION") pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
    } catch (_: Exception) { null }

    fun assess(pkg: String): AppRisk? {
        val pi = packageInfo(pkg) ?: return null
        val ai = pi.applicationInfo ?: return null
        return assess(pi, ai)
    }

    fun assess(pi: PackageInfo, ai: ApplicationInfo): AppRisk {
        val pkg = pi.packageName
        val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val label = ai.loadLabel(pm).toString()
        val installer = installerOf(pkg)
        val sideloaded = !isSystem && installer !in trustedInstallers
        val requested = pi.requestedPermissions ?: emptyArray()
        val flags = pi.requestedPermissionsFlags ?: IntArray(0)
        val granted = HashSet<String>()
        requested.forEachIndexed { i, p ->
            if (i < flags.size && (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) granted.add(p)
        }
        val hasInternet = Manifest.permission.INTERNET in requested

        val reasons = mutableListOf<String>()
        var score = 0
        fun add(points: Int, why: String) { score += points; reasons.add(why) }

        if (BlocklistManager.isKnownStalkerware(pkg)) add(100, "KNOWN STALKERWARE (listed in public spyware database)")
        if (sideloaded) add(20, if (installer == null) "Installed from outside an app store" else "Installed by $installer, not an app store")
        if (pkg in accessibilityPkgs) add(30, "Accessibility access: can read your screen and tap for you")
        if (pkg in adminPkgs) add(25, "Device administrator: can lock/wipe phone and resist uninstall")
        if (pkg in notifListenerPkgs) add(15, "Reads all notifications (incl. messages and 2FA codes)")

        if (!isSystem) {
            if (granted.any { it in SMS }) add(15, "Can read/send SMS")
            if (granted.any { it in CALLS }) add(10, "Can read call history / phone state")
            if (Manifest.permission.RECORD_AUDIO in granted) add(10, "Microphone access")
            if (Manifest.permission.CAMERA in granted) add(5, "Camera access")
            if (Manifest.permission.ACCESS_BACKGROUND_LOCATION in granted) add(10, "Location access in background")
            else if (Manifest.permission.ACCESS_FINE_LOCATION in granted) add(4, "Precise location access")
            if (Manifest.permission.READ_CONTACTS in granted) add(5, "Contacts access")
            if (opAllowed(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, pkg)) add(10, "Can draw over other apps (overlay attacks)")
            if (opAllowed("android:request_install_packages", ai.uid, pkg)) add(10, "Allowed to install other apps")
            if (Build.VERSION.SDK_INT >= 30 && opAllowed("android:manage_external_storage", ai.uid, pkg)) add(8, "Full access to all files")
            if (!ai.enabled) { /* disabled apps can't run */ score /= 2 }

            val spyCapability = Manifest.permission.RECORD_AUDIO in granted || granted.any { it in SMS } ||
                Manifest.permission.ACCESS_BACKGROUND_LOCATION in granted
            val control = pkg in accessibilityPkgs || pkg in adminPkgs || pkg in notifListenerPkgs
            if (sideloaded && spyCapability && control) add(30, "Matches the typical stalkerware pattern")
            if (isLauncherHidden(pkg) && sideloaded && (spyCapability || control)) add(20, "Has no app icon (hidden from the app drawer)")
        }

        val level = when {
            score >= 60 -> RiskLevel.HIGH
            score >= 30 -> RiskLevel.MEDIUM
            else -> RiskLevel.LOW
        }
        return AppRisk(pkg, label, score, level, reasons, sideloaded, installer, isSystem, hasInternet, ai.uid)
    }

    private fun isLauncherHidden(pkg: String): Boolean = pm.getLaunchIntentForPackage(pkg) == null

    fun allApps(includeSystem: Boolean): List<AppRisk> {
        val list = if (Build.VERSION.SDK_INT >= 33)
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        else @Suppress("DEPRECATION") pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        return list.mapNotNull { pi ->
            val ai = pi.applicationInfo ?: return@mapNotNull null
            val sys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (!includeSystem && sys) null
            else if (pi.packageName == ctx.packageName) null
            else try { assess(pi, ai) } catch (_: Exception) { null }
        }
    }

    companion object {
        val SMS = setOf(
            Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS,
            Manifest.permission.SEND_SMS, Manifest.permission.RECEIVE_MMS
        )
        val CALLS = setOf(
            Manifest.permission.READ_CALL_LOG, Manifest.permission.PROCESS_OUTGOING_CALLS,
            Manifest.permission.READ_PHONE_NUMBERS
        )
    }
}
