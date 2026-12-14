package com.molienda.s23shield.monitor

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.molienda.s23shield.Notifier
import com.molienda.s23shield.Prefs
import com.molienda.s23shield.audit.AppRiskScanner
import com.molienda.s23shield.audit.RiskLevel
import com.molienda.s23shield.audit.SecurityAuditor
import com.molienda.s23shield.audit.Severity
import com.molienda.s23shield.vpn.BlocklistManager
import java.util.concurrent.TimeUnit

/**
 * Runs every few hours, even when the app is closed (and after reboots):
 * re-audits the phone, alerts on NEW problems and on newly installed risky apps.
 */
class AuditJobService : JobService() {

    override fun onStartJob(params: JobParameters): Boolean {
        Thread {
            try { runChecks(applicationContext) } finally { jobFinished(params, false) }
        }.start()
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean = true

    companion object {
        private const val JOB_ID = 4242

        fun schedule(c: Context) {
            val js = c.getSystemService(JobScheduler::class.java)
            if (js.getPendingJob(JOB_ID) != null) return
            js.schedule(
                JobInfo.Builder(JOB_ID, ComponentName(c, AuditJobService::class.java))
                    .setPeriodic(TimeUnit.HOURS.toMillis(6))
                    .setPersisted(true)
                    .build()
            )
        }

        fun runChecks(c: Context) {
            BlocklistManager.ensureLoaded(c)

            // 1) New apps since last time
            val pm = c.packageManager
            val current = (if (Build.VERSION.SDK_INT >= 33)
                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            else @Suppress("DEPRECATION") pm.getInstalledApplications(0)).map { it.packageName }.toSet()
            val known = Prefs.knownPackages(c)
            if (known.isNotEmpty()) {
                val scanner = AppRiskScanner(c)
                for (pkg in current - known) {
                    val r = scanner.assess(pkg) ?: continue
                    if (r.level >= RiskLevel.MEDIUM) {
                        Notifier.alert(
                            c, "newapp:$pkg",
                            if (r.level == RiskLevel.HIGH) "Dangerous app installed" else "New app needs review",
                            "${r.label}: ${r.reasons.take(3).joinToString("; ")}",
                            action = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))
                        )
                    }
                }
            }
            Prefs.setKnownPackages(c, current)

            // 2) Full audit; alert only on issues that weren't there before
            val auditor = SecurityAuditor(c)
            val findings = auditor.runAll()
            Prefs.setLastScan(c, auditor.score(findings))
            val serious = findings.filter { it.severity == Severity.CRITICAL || it.severity == Severity.HIGH }
            val previously = Prefs.knownIssues(c)
            val fresh = serious.filter { it.id !in previously && it.id != "shield" }
            if (fresh.isNotEmpty()) {
                Notifier.alert(
                    c, "audit:${fresh.joinToString { it.id }}",
                    if (fresh.size == 1) fresh[0].title else "${fresh.size} new security problems",
                    fresh.joinToString("\n") { "• ${it.title}" },
                    tab = 1
                )
            }
            Prefs.setKnownIssues(c, serious.map { it.id }.toSet())
        }
    }
}
