package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.OrderSource
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceCursor
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant

/** JSON codec used only inside the encrypted local source queue. */
internal object SourceCandidateCodec {
    private const val MAX_BODY_CHARS = 256 * 1024
    private const val MAX_EVENT_ID_CHARS = 256

    fun encode(source: SourceCandidate): String = JSONObject()
        .put("channel", source.channel.wireValue)
        .put("source_event_id", source.sourceEventId)
        .put("body", source.body)
        .putOpt("physical_binding_id", source.physicalBindingId)
        .putOpt("source_profile_id", source.sourceProfileId)
        .putOpt("attempt_id", source.attemptId)
        .putOpt("sender", source.sender)
        .putOpt("line_fingerprint", source.lineFingerprint)
        .putOpt("recipient", source.recipient)
        .putOpt("delivered_to", source.deliveredTo)
        .putOpt("original_recipient", source.originalRecipient)
        .put("recipient_addresses", JSONArray().also { values -> source.recipientAddresses.forEach(values::put) })
        .putOpt("mailbox_connection_id", source.mailboxConnectionId)
        .putOpt("subject", source.subject)
        .putOpt("package_name", source.packageName)
        .putOpt("signing_certificate_sha256", source.signingCertificateSha256)
        .putOpt("subscription_id", source.subscriptionId)
        .putOpt("partition_value", source.partitionValue)
        .put("deduplication_uncertain", source.deduplicationUncertain)
        .putOpt("provider_attempt_id", source.providerAttemptId)
        .putOpt("provider_message_id", source.providerMessageId)
        .putOpt("source_cursor", source.sourceCursor?.let(::cursorJson))
        .put("order_source", source.orderSource.wireValue)
        .put("order_value", source.orderValue)
        .put("representation", source.representation)
        .put("received_at", source.receivedAt.toString())
        .put("observed_at", source.observedAt.toString())
        .putOpt("source_expires_at", source.sourceExpiresAt?.toString())
        .toString()

    /**
     * Stable identity for durable queue idempotency.  Observation time and
     * the uncertainty flag are processing metadata, so they are intentionally
     * excluded; a repeated provider scan must not create another queue row.
     * Every source/routing field that can change the meaning of an event is
     * included, including the logical event ID and physical binding.
     */
    fun stableFingerprintMaterial(source: SourceCandidate): String = listOf(
        source.channel.wireValue,
        source.sourceEventId,
        source.body,
        source.physicalBindingId,
        source.sourceProfileId,
        source.attemptId,
        source.sender,
        source.lineFingerprint,
        source.recipient,
        source.deliveredTo,
        source.originalRecipient,
        source.recipientAddresses.joinToString("\u001e"),
        source.mailboxConnectionId,
        source.subject,
        source.packageName,
        source.signingCertificateSha256,
        source.subscriptionId,
        source.partitionValue,
        source.providerAttemptId,
        source.providerMessageId,
        source.sourceCursor?.kind,
        source.sourceCursor?.value,
        source.sourceCursor?.reliable?.toString(),
        source.orderSource.wireValue,
        source.orderValue,
        source.representation,
        source.receivedAt.toString(),
        source.sourceExpiresAt?.toString(),
    ).joinToString("\u001f", transform = ::lengthPrefixed)

    fun decode(encoded: String): SourceCandidate? {
        if (encoded.length > MAX_BODY_CHARS * 8) return null
        return runCatching {
            val value = JSONObject(encoded)
            val body = value.getString("body")
            val eventId = value.getString("source_event_id")
            if (body.length > MAX_BODY_CHARS || eventId.length > MAX_EVENT_ID_CHARS || eventId.isBlank()) return null
            val cursor = value.optJSONObject("source_cursor")?.let {
                SourceCursor(
                    kind = it.getString("kind"),
                    value = it.getString("value"),
                    reliable = it.optBoolean("reliable", true),
                ).takeIf(SourceCursor::isWellFormed)
                    ?: return null
            }
            val recipients = value.optJSONArray("recipient_addresses")?.let { values ->
                buildList {
                    for (index in 0 until values.length()) {
                        values.optString(index).takeIf { it.isNotBlank() }?.let(::add)
                    }
                }
            }.orEmpty()
            SourceCandidate(
                channel = Channel.fromWire(value.getString("channel")) ?: return null,
                sourceEventId = eventId,
                body = body,
                physicalBindingId = value.optString("physical_binding_id").takeIf { it.isNotBlank() },
                sourceProfileId = value.optString("source_profile_id").takeIf { it.isNotBlank() },
                attemptId = value.optString("attempt_id").takeIf { it.isNotBlank() },
                sender = value.optString("sender").takeIf { it.isNotBlank() },
                lineFingerprint = value.optString("line_fingerprint").takeIf { it.isNotBlank() },
                recipient = value.optString("recipient").takeIf { it.isNotBlank() },
                deliveredTo = value.optString("delivered_to").takeIf { it.isNotBlank() },
                originalRecipient = value.optString("original_recipient").takeIf { it.isNotBlank() },
                recipientAddresses = recipients,
                mailboxConnectionId = value.optString("mailbox_connection_id").takeIf { it.isNotBlank() },
                subject = value.optString("subject").takeIf { it.isNotBlank() },
                packageName = value.optString("package_name").takeIf { it.isNotBlank() },
                signingCertificateSha256 = value.optString("signing_certificate_sha256").takeIf { it.isNotBlank() },
                subscriptionId = value.optString("subscription_id").takeIf { it.isNotBlank() },
                partitionValue = value.optString("partition_value").takeIf { it.isNotBlank() },
                deduplicationUncertain = value.optBoolean("deduplication_uncertain", false),
                providerAttemptId = value.optString("provider_attempt_id").takeIf { it.isNotBlank() },
                providerMessageId = value.optString("provider_message_id").takeIf { it.isNotBlank() },
                sourceCursor = cursor,
                orderSource = OrderSource.fromWire(value.optString("order_source"))
                    ?: return null,
                orderValue = value.optString("order_value"),
                representation = value.optString("representation", "provider")
                    .takeIf { it.length <= 64 && it.isNotBlank() } ?: return null,
                receivedAt = Instant.parse(value.getString("received_at")),
                observedAt = Instant.parse(value.getString("observed_at")),
                sourceExpiresAt = value.optString("source_expires_at")
                    .takeIf { it.isNotBlank() }?.let(Instant::parse),
            )
        }.getOrNull()
    }

    private fun cursorJson(value: SourceCursor): JSONObject = JSONObject()
        .put("kind", value.kind)
        .put("value", value.value)
        .put("reliable", value.reliable)

    private fun lengthPrefixed(value: String?): String = value?.let { "${it.length}:$it" } ?: "-"
}
