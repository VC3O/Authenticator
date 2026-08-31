package com.riftweld.authenticator.source

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import androidx.core.content.ContextCompat
import com.riftweld.authenticator.security.SecureStore
import com.riftweld.authenticator.service.CapabilityForegroundService

/** Receives direct SMS and persists the raw message before waking the service. */
class IncomingSmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val secureStore = SecureStore(context)
        val eventDatabase = LocalEventDatabase(context)
        val source = try {
            SmsSourceReader.fromBroadcast(context, intent, secureStore, eventDatabase)
        } finally {
            eventDatabase.close()
        } ?: return
        runCatching {
            val queue = PendingSourceQueue(context, secureStore)
            try {
                queue.enqueue(source)
            } finally {
                queue.close()
            }
        }
        startService(context, source.sourceEventId)
    }

    private fun startService(context: Context, sourceEventId: String) {
        val serviceIntent = Intent(context, CapabilityForegroundService::class.java)
            .setAction(CapabilityForegroundService.ACTION_SOURCE)
            .putExtra(CapabilityForegroundService.EXTRA_SOURCE_EVENT_ID, sourceEventId)
        runCatching { ContextCompat.startForegroundService(context, serviceIntent) }
    }
}
