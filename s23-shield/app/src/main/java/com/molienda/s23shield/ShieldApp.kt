package com.molienda.s23shield

import android.app.Application
import com.molienda.s23shield.monitor.AuditJobService

class ShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Notifier.createChannels(this)
        AuditJobService.schedule(this)
    }
}
