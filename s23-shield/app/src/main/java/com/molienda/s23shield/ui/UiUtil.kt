package com.molienda.s23shield.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.provider.Settings
import android.widget.Toast
import androidx.core.content.ContextCompat
import com.molienda.s23shield.R
import com.molienda.s23shield.audit.Severity

fun Context.openSafely(intent: Intent) {
    try {
        startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        try {
            startActivity(Intent(Settings.ACTION_SETTINGS))
        } catch (_: Exception) {
            Toast.makeText(this, "Couldn't open settings", Toast.LENGTH_SHORT).show()
        }
    } catch (_: SecurityException) {
        startActivity(Intent(Settings.ACTION_SETTINGS))
    }
}

fun Context.severityColor(s: Severity): Int = ContextCompat.getColor(
    this, when (s) {
        Severity.CRITICAL -> R.color.sev_critical
        Severity.HIGH -> R.color.sev_high
        Severity.MEDIUM -> R.color.sev_medium
        Severity.LOW -> R.color.sev_low
        Severity.INFO -> R.color.sev_info
        Severity.OK -> R.color.sev_ok
    }
)

fun Context.scoreColor(score: Int): ColorStateList = ColorStateList.valueOf(
    ContextCompat.getColor(
        this, when {
            score >= 85 -> R.color.sev_ok
            score >= 65 -> R.color.sev_medium
            score >= 0 -> R.color.sev_critical
            else -> R.color.sev_info
        }
    )
)
