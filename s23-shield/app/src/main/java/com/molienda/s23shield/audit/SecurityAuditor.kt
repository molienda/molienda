package com.molienda.s23shield.audit

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.molienda.s23shield.vpn.ShieldVpnService
import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.time.LocalDate
import java.time.temporal.ChronoUnit

enum class Severity(val weight: Int, val label: String) {
    CRITICAL(25, "CRITICAL"),
    HIGH(12, "HIGH"),
    MEDIUM(6, "MEDIUM"),
    LOW(2, "LOW"),
    INFO(0, "INFO"),
    OK(0, "OK"),
}

data class Finding(
    val id: String,
    val severity: Severity,
    val title: String,
    val detail: String,
    val action: Intent? = null,
    val actionLabel: String? = null,
)

/** Checks the phone's configuration for weaknesses an attacker could use. */
class SecurityAuditor(private val ctx: Context) {

    private val cr = ctx.contentResolver
    private val pm = ctx.packageManager

    fun runAll(): List<Finding> {
        val out = mutableListOf<Finding>()
        val checks: List<() -> List<Finding>> = listOf(
            { listOf(shield()) }, { listOf(screenLock()) }, { listOf(patchLevel()) },
            { listOf(encryption()) }, { rootAndBootloader() }, { listOf(developerOptions()) },
            { adb() }, { userCertificates() }, { listOfNotNull(proxy()) }, { listOf(privateDns()) },
            { accessibility() }, { deviceAdmins() }, { notificationListeners() }, { installers() }, { riskyApps() },
        )
        for (c in checks) {
            try { out.addAll(c()) } catch (_: Exception) { /* one broken check must not break the scan */ }
        }
        return out.sortedBy { it.severity.ordinal }
    }

    fun score(findings: List<Finding>): Int =
        (100 - findings.sumOf { it.severity.weight }).coerceIn(0, 100)

    private fun isSystemApp(pkg: String): Boolean = try {
        (pm.getApplicationInfo(pkg, 0).flags and ApplicationInfo.FLAG_SYSTEM) != 0
    } catch (_: Exception) { false }

    private fun label(pkg: String): String = try {
        pm.getApplicationInfo(pkg, 0).loadLabel(pm).toString()
    } catch (_: Exception) { pkg }

    private fun appDetails(pkg: String) =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))

    // ------------------------------------------------------------------

    private fun shield() = if (ShieldVpnService.running && com.molienda.s23shield.Prefs.lockdownDetected(ctx))
        Finding("shield", Severity.HIGH, "\"Block connections without VPN\" is on",
            "It blocks your internet while S23 Shield runs. Open VPN settings, tap the gear next to S23 Shield and turn it OFF (keep Always-on VPN ON).",
            Intent(Settings.ACTION_VPN_SETTINGS), "Open VPN settings")
    else if (ShieldVpnService.running)
        Finding("shield", Severity.OK, "Connection shield is on", "Suspicious and malicious connections are being blocked.")
    else
        Finding("shield", Severity.HIGH, "Connection shield is off",
            "Turn the shield on (Home tab) so connections to spyware, malware and phishing servers are blocked.")

    private fun screenLock(): Finding {
        val km = ctx.getSystemService(KeyguardManager::class.java)
        return if (km.isDeviceSecure)
            Finding("lock", Severity.OK, "Screen lock is set", "A PIN, password or pattern protects your phone.")
        else Finding(
            "lock", Severity.CRITICAL, "No secure screen lock",
            "Anyone holding your phone can open it and install spyware. Set a PIN or password (6+ digits) and enable fingerprint/face unlock.",
            Intent(Settings.ACTION_SECURITY_SETTINGS), "Set screen lock"
        )
    }

    private fun patchLevel(): Finding {
        val patch = Build.VERSION.SECURITY_PATCH
        val days = try { ChronoUnit.DAYS.between(LocalDate.parse(patch), LocalDate.now()) } catch (_: Exception) { -1L }
        val action = Intent(Settings.ACTION_DEVICE_INFO_SETTINGS)
        return when {
            days < 0 -> Finding("patch", Severity.INFO, "Security patch: $patch", "Could not read the patch date.")
            days > 120 -> Finding("patch", Severity.HIGH, "Security updates are $days days old",
                "Patch level $patch. Known hacks for this version are public. Go to Settings › Software update › Download and install.",
                action, "Open settings")
            days > 60 -> Finding("patch", Severity.MEDIUM, "Security update available soon/overdue",
                "Patch level $patch ($days days old). Samsung ships monthly fixes for the S23 Ultra: check Settings › Software update.",
                action, "Open settings")
            else -> Finding("patch", Severity.OK, "Security patch is recent", "Patch level $patch (Android ${Build.VERSION.RELEASE}).")
        }
    }

    private fun encryption(): Finding {
        val st = ctx.getSystemService(DevicePolicyManager::class.java).storageEncryptionStatus
        return if (st == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            st == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER
        ) Finding("enc", Severity.OK, "Storage is encrypted", "Your data can't be read if the phone is stolen while locked.")
        else Finding("enc", Severity.HIGH, "Storage encryption not active",
            "Set a secure screen lock so your data is encrypted.", Intent(Settings.ACTION_SECURITY_SETTINGS), "Open settings")
    }

    private fun getprop(name: String): String = try {
        val p = Runtime.getRuntime().exec(arrayOf("getprop", name))
        p.inputStream.bufferedReader().readText().trim().also { p.waitFor() }
    } catch (_: Exception) { "" }

    private fun rootAndBootloader(): List<Finding> {
        val out = mutableListOf<Finding>()
        val suPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/sbin/su",
            "/vendor/bin/su", "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su", "/data/adb/magisk",
        )
        val rootPkgs = listOf("com.topjohnwu.magisk", "eu.chainfire.supersu", "me.weishu.kernelsu", "io.github.huskydg.magisk")
        val evidence = mutableListOf<String>()
        suPaths.filter { File(it).exists() }.forEach { evidence.add(it) }
        rootPkgs.filter { try { pm.getPackageInfo(it, 0); true } catch (_: Exception) { false } }.forEach { evidence.add(it) }
        if (Build.TAGS?.contains("test-keys") == true) evidence.add("test-keys build")
        out += if (evidence.isNotEmpty()) Finding("root", Severity.CRITICAL, "Phone appears rooted",
            "Root access lets any app with root bypass every Android protection. Evidence: ${evidence.joinToString()}. If you didn't root it yourself, back up and factory-reset immediately.")
        else Finding("root", Severity.OK, "No root detected", "No root binaries or root manager apps found.")

        val vb = getprop("ro.boot.verifiedbootstate")
        val locked = getprop("ro.boot.flash.locked")
        if (vb == "orange" || locked == "0") out += Finding("boot", Severity.HIGH, "Bootloader is unlocked",
            "The system can be modified without your knowledge. Unless you did this on purpose, re-lock it or get the phone checked by Samsung.")
        else if (vb == "green") out += Finding("boot", Severity.OK, "Verified boot: green", "The operating system is untampered and verified by Samsung.")
        return out
    }

    private fun developerOptions(): Finding =
        if (Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
            Finding("dev", Severity.MEDIUM, "Developer options are on",
                "They expose debugging features attackers can abuse. Turn them off unless you need them.",
                Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS), "Turn off")
        else Finding("dev", Severity.OK, "Developer options are off", "")

    private fun adb(): List<Finding> {
        val out = mutableListOf<Finding>()
        if (Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1)
            out += Finding("adb", Severity.HIGH, "USB debugging is on",
                "A computer or malicious charger could install apps and read data over USB. Turn off USB debugging.",
                Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS), "Turn off")
        if (Settings.Global.getInt(cr, "adb_wifi_enabled", 0) == 1)
            out += Finding("adbwifi", Severity.CRITICAL, "Wireless debugging is on",
                "Devices on the same Wi-Fi may be able to control your phone. Turn off Wireless debugging now.",
                Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS), "Turn off")
        return out
    }

    private fun userCertificates(): List<Finding> {
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null, null)
        val user = ks.aliases().toList().filter { it.startsWith("user:") }
        if (user.isEmpty()) return listOf(Finding("ca", Severity.OK, "No extra certificates installed",
            "Nobody can silently decrypt your HTTPS traffic with a custom certificate."))
        val names = user.mapNotNull { (ks.getCertificate(it) as? X509Certificate)?.subjectX500Principal?.name }
            .map { n -> Regex("CN=([^,]+)").find(n)?.groupValues?.get(1) ?: n }
        return listOf(Finding("ca", Severity.HIGH, "${user.size} user-installed certificate(s)",
            "Installed certificates can let someone intercept and read your encrypted traffic (man-in-the-middle). Remove any you don't recognise: ${names.joinToString()}.\nSettings › Security and privacy › More security settings › User certificates.",
            Intent(Settings.ACTION_SECURITY_SETTINGS), "Open settings"))
    }

    private fun proxy(): Finding? {
        val p = ctx.getSystemService(ConnectivityManager::class.java).defaultProxy
        val host = p?.host ?: System.getProperty("http.proxyHost")
        return if (!host.isNullOrBlank())
            Finding("proxy", Severity.HIGH, "Traffic goes through a proxy ($host)",
                "A proxy can watch or alter your traffic. Remove it in Wi-Fi settings › network › Proxy unless you set it up yourself.",
                Intent(Settings.ACTION_WIFI_SETTINGS), "Wi-Fi settings")
        else null
    }

    private fun privateDns(): Finding {
        val mode = Settings.Global.getString(cr, "private_dns_mode") ?: "opportunistic"
        val spec = Settings.Global.getString(cr, "private_dns_specifier") ?: ""
        val action = Intent(Settings.ACTION_WIRELESS_SETTINGS)
        return if (mode == "hostname")
            Finding("pdns", Severity.LOW, "Private DNS set to $spec",
                "Your DNS is encrypted, but this bypasses S23 Shield's threat filtering. To use the shield, set Private DNS to Off or Automatic (Settings › Connections › More connection settings › Private DNS).",
                action, "Open settings")
        else Finding("pdns", Severity.INFO, "Private DNS: $mode", "S23 Shield can filter DNS lookups.")
    }

    private fun enabledComponents(key: String): List<ComponentName> =
        (Settings.Secure.getString(cr, key) ?: "").split(':').mapNotNull { ComponentName.unflattenFromString(it) }

    private fun accessibility(): List<Finding> =
        enabledComponents(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            .map { it.packageName }.distinct().filterNot { isSystemApp(it) }
            .map { pkg ->
                Finding("acc:$pkg", Severity.HIGH, "${label(pkg)} has Accessibility access",
                    "This lets the app see everything on screen (passwords, messages) and tap buttons for you — the #1 trick used by banking trojans and stalkerware. Turn it off unless you know exactly why it needs it.",
                    Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS), "Review")
            }

    private fun deviceAdmins(): List<Finding> =
        (ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins ?: emptyList())
            .map { it.packageName }.distinct().filterNot { isSystemApp(it) }
            .map { pkg ->
                Finding("admin:$pkg", Severity.HIGH, "${label(pkg)} is a device administrator",
                    "Device admins can lock or wipe your phone and block their own removal. Revoke it in Settings › Security and privacy › More security settings › Device admin apps.",
                    appDetails(pkg), "Review app")
            }

    private fun notificationListeners(): List<Finding> =
        enabledComponents("enabled_notification_listeners")
            .map { it.packageName }.distinct().filterNot { isSystemApp(it) }
            .map { pkg ->
                Finding("notif:$pkg", Severity.MEDIUM, "${label(pkg)} reads all notifications",
                    "It can see your messages and one-time login codes. Fine for smartwatches/trusted apps; otherwise remove access.",
                    Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS), "Review")
            }

    private fun installers(): List<Finding> {
        val appOps = ctx.getSystemService(android.app.AppOpsManager::class.java)
        val pkgs = if (Build.VERSION.SDK_INT >= 33)
            pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
        else @Suppress("DEPRECATION") pm.getInstalledApplications(0)
        return pkgs.filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .filter {
                try {
                    appOps.unsafeCheckOpNoThrow("android:request_install_packages", it.uid, it.packageName) ==
                        android.app.AppOpsManager.MODE_ALLOWED
                } catch (_: Exception) { false }
            }
            .map { ai ->
                Finding("install:${ai.packageName}", Severity.MEDIUM, "${ai.loadLabel(pm)} can install apps",
                    "Apps allowed to install other apps are how most malware gets onto phones. Turn off 'Install unknown apps' for it unless needed.",
                    Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ai.packageName}")), "Turn off")
            }
    }

    private fun riskyApps(): List<Finding> =
        AppRiskScanner(ctx).allApps(includeSystem = false)
            .filter { it.level != RiskLevel.LOW }
            .sortedByDescending { it.score }
            .map { r ->
                val sev = if (r.score >= 100) Severity.CRITICAL else if (r.level == RiskLevel.HIGH) Severity.HIGH else Severity.LOW
                Finding("app:${r.packageName}", sev,
                    when {
                        r.score >= 100 -> "${r.label} is known stalkerware"
                        sev == Severity.HIGH -> "${r.label} looks risky"
                        else -> "${r.label} has sensitive permissions"
                    },
                    r.reasons.joinToString("\n• ", prefix = "• ") + if (sev == Severity.LOW)
                        "\n\nNormal for many popular apps. Tap Review app › Permissions to remove any it doesn't need."
                    else "\n\nIf you don't recognise or need it, uninstall it.",
                    appDetails(r.packageName), "Review app")
            }
}
