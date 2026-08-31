package com.riftweld.authenticator.source

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.riftweld.authenticator.service.CapabilityForegroundService

/** Wakes the foreground relay out of Doze without requiring device ownership. */
class RecoveryAlarmReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != CapabilityForegroundService.ACTION_RECOVERY) return
        runCatching {
            ContextCompat.startForegroundService(
                context,
                Intent(context, CapabilityForegroundService::class.java)
                    .setAction(CapabilityForegroundService.ACTION_RECOVERY),
            )
        }
    }
}
