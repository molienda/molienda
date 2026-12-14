package com.molienda.s23shield

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

object Notifier {
    const val CH_SHIELD = "shield"
    const val CH_ALERTS = "alerts"
    const val ID_SHIELD = 1

    fun createChannels(c: Context) {
        val nm = c.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CH_SHIELD, "Shield status", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Ongoing notification while the connection shield is active"
                setShowBadge(false)
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_ALERTS, "Security alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Blocked threats, risky new apps, unsafe Wi-Fi and new security issues"
            }
        )
    }

    private fun openApp(c: Context, tab: Int = 0): PendingIntent =
        PendingIntent.getActivity(
            c, tab,
            Intent(c, MainActivity::class.java)
                .putExtra(MainActivity.EXTRA_TAB, tab)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

    fun shieldNotification(c: Context, checked: Long, blocked: Long): Notification =
        NotificationCompat.Builder(c, CH_SHIELD)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Shield active")
            .setContentText("$checked connections checked · $blocked blocked")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openApp(c, 0))
            .build()

    fun alert(c: Context, key: String, title: String, text: String, tab: Int = 0, action: Intent? = null) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(c, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val content = if (action != null)
            PendingIntent.getActivity(c, key.hashCode(), action.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE)
        else openApp(c, tab)
        val n = NotificationCompat.Builder(c, CH_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(content)
            .build()
        try {
            NotificationManagerCompat.from(c).notify(key.hashCode() and 0x7fffffff or 0x1000, n)
        } catch (_: SecurityException) {
        }
    }
}
