package com.riftweld.authenticator.source

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.Uri
import android.provider.Telephony
import android.telephony.SmsMessage
import android.telephony.SubscriptionManager
import androidx.core.content.ContextCompat
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.LocalConfiguration
import com.riftweld.authenticator.model.OrderSource
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceCursor
import com.riftweld.authenticator.security.SecureStore
import java.time.Instant

/** Normalized SMS input shared by the broadcast path and provider recovery. */
object SmsSourceReader {
    private const val MAX_BODY_CHARS = 16 * 1024
    private const val RECOVERY_WINDOW_MS = 20 * 60 * 1_000L

    fun fromBroadcast(
        context: Context,
        intent: Intent,
        secureStore: SecureStore = SecureStore(context.applicationContext),
        eventDatabase: LocalEventDatabase,
    ): SourceCandidate? {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return null
        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent).orEmpty()
        if (messages.isEmpty()) return null
        val body = messages.joinToString(separator = "") { it.messageBody.orEmpty() }
        if (body.isBlank() || body.length > MAX_BODY_CHARS) return null
        val sender = messages.firstOrNull()?.originatingAddress ?: return null
        val receivedAt = Instant.ofEpochMilli(
            messages.minOfOrNull { it.timestampMillis } ?: System.currentTimeMillis(),
        )
        val subscriptionId = subscriptionId(intent)
        val provider = findProviderMessage(context, sender, body, receivedAt, subscriptionId)
        return candidate(
            context = context,
            secureStore = secureStore,
            body = body,
            sender = sender,
            receivedAt = receivedAt,
            subscriptionId = subscriptionId ?: provider?.subscriptionId,
            providerMessageId = provider?.id,
            eventDatabase = eventDatabase,
        )
    }

    /**
     * Backfills recent provider rows after process death, permission recovery,
     * or a missed broadcast.  The provider ID makes each row stable across
     * repeated recovery scans.
     */
    fun queryRecent(
        context: Context,
        secureStore: SecureStore = SecureStore(context.applicationContext),
        eventDatabase: LocalEventDatabase,
        sinceEpochMs: Long = System.currentTimeMillis() - RECOVERY_WINDOW_MS,
    ): List<SourceCandidate> {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS) !=
            PackageManager.PERMISSION_GRANTED
        ) return emptyList()
        val configuration = LocalConfiguration.load(context)
        val result = mutableListOf<SourceCandidate>()
        val projection = arrayOf(COLUMN_ID, COLUMN_ADDRESS, COLUMN_BODY, COLUMN_DATE, COLUMN_SUBSCRIPTION)
        runCatching {
            context.contentResolver.query(
                Telephony.Sms.Inbox.CONTENT_URI,
                projection,
                "$COLUMN_DATE >= ?",
                arrayOf(sinceEpochMs.toString()),
                "$COLUMN_DATE ASC",
            )?.use { cursor ->
                while (cursor.moveToNext() && result.size < MAX_RECOVERY_ROWS) {
                    val body = cursor.string(COLUMN_BODY) ?: continue
                    val sender = cursor.string(COLUMN_ADDRESS) ?: continue
                    if (body.isBlank() || body.length > MAX_BODY_CHARS) continue
                    val receivedAt = Instant.ofEpochMilli(
                        cursor.long(COLUMN_DATE).takeIf { it > 0L } ?: System.currentTimeMillis(),
                    )
                    val subscription = cursor.string(COLUMN_SUBSCRIPTION)
                    val providerId = cursor.string(COLUMN_ID) ?: continue
                    result += candidate(
                        context = context,
                        secureStore = secureStore,
                        body = body,
                        sender = sender,
                        receivedAt = receivedAt,
                        subscriptionId = subscription,
                        providerMessageId = providerId,
                        configuration = configuration,
                        eventDatabase = eventDatabase,
                    )
                }
            }
        }
        return result
    }

    private fun candidate(
        context: Context,
        secureStore: SecureStore,
        body: String,
        sender: String,
        receivedAt: Instant,
        subscriptionId: String?,
        providerMessageId: String?,
        configuration: LocalConfiguration = LocalConfiguration.load(context),
        eventDatabase: LocalEventDatabase,
    ): SourceCandidate {
        if (eventDatabase.state(OBSERVATION_KEY) == null) {
            secureStore.get(OBSERVATION_KEY)?.let { legacy ->
                eventDatabase.setState(OBSERVATION_KEY, legacy)
                secureStore.delete(OBSERVATION_KEY)
            }
        }
        val observation = eventDatabase.nextCounter(OBSERVATION_KEY)
        val bindingId = subscriptionId?.let { value ->
            configuration.physicalBindings.firstOrNull {
                it.channel == Channel.SMS && it.localIdentifier == value && it.enabled
            }?.physicalBindingId
        }
        val identityMaterial = if (providerMessageId != null) {
            "provider|$providerMessageId"
        } else {
            // A provider-less event is intentionally marked uncertain.  The
            // monotonic observation suffix prevents identical simultaneous
            // messages from receiving one event ID by timestamp collision.
            "fallback|$subscriptionId|$sender|$body|${receivedAt.toEpochMilli()}|$observation"
        }
        val sourceEventId = "sms-direct-${secureStore.fingerprint(identityMaterial).take(64)}"
        val sourceCursor = if (providerMessageId != null) {
            // The provider row ID is stable across recovery scans and is the
            // strongest available SMS ordering signal.
            SourceCursor("sms", providerMessageId, reliable = true)
        } else {
            // A broadcast without a readable provider row is still retained,
            // but only its local monotonic observation can be used.  The
            // gateway will fail closed if that observation cannot be compared.
            SourceCursor("local", observation.toString(), reliable = true)
        }
        return SourceCandidate(
            channel = Channel.SMS,
            sourceEventId = sourceEventId,
            body = body,
            physicalBindingId = bindingId,
            sender = sender,
            subscriptionId = subscriptionId,
            providerMessageId = providerMessageId,
            sourceCursor = sourceCursor,
            orderSource = OrderSource.SOURCE_CURSOR,
            orderValue = sourceCursor.value,
            representation = "sms_direct",
            receivedAt = receivedAt,
            observedAt = Instant.now(),
        )
    }

    private fun subscriptionId(intent: Intent): String? {
        val keys = listOf(
            SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX,
            "subscription",
            "sub_id",
            "subscription_id",
        )
        return keys.asSequence().mapNotNull { key ->
            intent.extras?.get(key)?.toString()?.toIntOrNull()
                ?.takeIf { it != SubscriptionManager.INVALID_SUBSCRIPTION_ID }
                ?.toString()
        }.firstOrNull()
    }

    private fun findProviderMessage(
        context: Context,
        sender: String,
        body: String,
        receivedAt: Instant,
        subscriptionId: String?,
    ): ProviderMessage? {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS) !=
            PackageManager.PERMISSION_GRANTED
        ) return null
        val lower = receivedAt.toEpochMilli() - PROVIDER_MATCH_WINDOW_MS
        val upper = receivedAt.toEpochMilli() + PROVIDER_MATCH_WINDOW_MS
        val selection = buildString {
            append("$COLUMN_ADDRESS = ? AND $COLUMN_DATE BETWEEN ? AND ?")
            if (subscriptionId != null) append(" AND $COLUMN_SUBSCRIPTION = ?")
        }
        val args = buildList {
            add(sender)
            add(lower.toString())
            add(upper.toString())
            if (subscriptionId != null) add(subscriptionId)
        }.toTypedArray()
        return runCatching {
            context.contentResolver.query(
                Telephony.Sms.Inbox.CONTENT_URI,
                arrayOf(COLUMN_ID, COLUMN_BODY, COLUMN_DATE, COLUMN_SUBSCRIPTION),
                selection,
                args,
                "$COLUMN_DATE ASC",
            )?.use { cursor ->
                generateSequence { if (cursor.moveToNext()) cursor.currentProviderMessage() else null }
                    .filter { it.body == body }
                    .minByOrNull { kotlin.math.abs(it.receivedAt - receivedAt.toEpochMilli()) }
            }
        }.getOrNull()
    }

    private fun Cursor.currentProviderMessage(): ProviderMessage? {
        val id = string(COLUMN_ID) ?: return null
        val body = string(COLUMN_BODY) ?: return null
        return ProviderMessage(
            id = id,
            body = body,
            receivedAt = long(COLUMN_DATE),
            subscriptionId = string(COLUMN_SUBSCRIPTION),
        )
    }

    private fun Cursor.string(column: String): String? = getColumnIndex(column)
        .takeIf { it >= 0 && !isNull(it) }
        ?.let { getString(it).takeIf(String::isNotBlank) }

    private fun Cursor.long(column: String): Long = getColumnIndex(column)
        .takeIf { it >= 0 && !isNull(it) }
        ?.let(::getLong) ?: 0L

    private data class ProviderMessage(
        val id: String,
        val body: String,
        val receivedAt: Long,
        val subscriptionId: String?,
    )

    private const val COLUMN_ID = "_id"
    private const val COLUMN_ADDRESS = "address"
    private const val COLUMN_BODY = "body"
    private const val COLUMN_DATE = "date"
    private const val COLUMN_SUBSCRIPTION = "sub_id"
    private const val OBSERVATION_KEY = "sms_observation_sequence"
    private const val PROVIDER_MATCH_WINDOW_MS = 60_000L
    private const val MAX_RECOVERY_ROWS = 200
}
