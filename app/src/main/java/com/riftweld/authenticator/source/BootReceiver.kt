package com.riftweld.authenticator.source

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.riftweld.authenticator.service.CapabilityForegroundService

/** Restarts the local relay after reboot or package replacement. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != Intent.ACTION_MY_PACKAGE_REPLACED &&
            intent.action != Intent.ACTION_USER_UNLOCKED
        ) return
        runCatching {
            ContextCompat.startForegroundService(
                context,
                Intent(context, CapabilityForegroundService::class.java),
            )
        }
    }
}
