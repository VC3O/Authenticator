package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.SourceCandidate

enum class DeduplicationDecision { ACCEPT, DUPLICATE, UNCERTAIN, PENDING }

/**
 * Pure, binding-scoped decision rules shared by the durable event ledger and
 * deterministic unit tests.  The database still supplies only events from
 * the same binding, while this second scope check protects callers that pass
 * an in-memory projection directly.
 */
internal object SourceEventDeduplicator {
    fun relationship(
        source: SourceCandidate,
        senderFingerprint: String?,
        recent: List<ExistingSourceEvent>,
    ): DeduplicationDecision {
        val scopedRecent = recent.filter { it.physicalBindingId == source.physicalBindingId }
        if (source.channel != Channel.SMS || scopedRecent.isEmpty()) {
            return DeduplicationDecision.ACCEPT
        }

        val sameProviderIdentity = source.providerMessageId != null && scopedRecent.any {
            it.providerMessageId == source.providerMessageId &&
                it.representation == source.representation
        }
        if (sameProviderIdentity) return DeduplicationDecision.DUPLICATE

        val sameRepresentation = scopedRecent.filter { it.representation == source.representation }
        val sameObservedMessage = sameRepresentation.filter {
            senderFingerprint != null &&
                it.senderFingerprint != null &&
                senderFingerprint == it.senderFingerprint &&
                kotlin.math.abs(it.receivedAt - source.receivedAt.toEpochMilli()) <= DEDUP_WINDOW_MS
        }
        if (sameObservedMessage.size == 1) {
            val prior = sameObservedMessage.single()
            return when {
                source.providerMessageId == null && prior.providerMessageId == null ->
                    DeduplicationDecision.UNCERTAIN
                source.providerMessageId != null && prior.providerMessageId != null &&
                    source.providerMessageId != prior.providerMessageId ->
                    DeduplicationDecision.UNCERTAIN
                else -> DeduplicationDecision.DUPLICATE
            }
        }
        if (sameObservedMessage.size > 1) return DeduplicationDecision.UNCERTAIN

        val opposite = scopedRecent.filter { it.representation != source.representation }
        if (opposite.isEmpty()) {
            // Multiple direct provider rows (or multiple notifications with
            // no stable key) are distinct observations and must remain
            // visible to the fail-closed matcher.
            return DeduplicationDecision.UNCERTAIN
        }

        val exactFallback = opposite.filter {
            senderFingerprint != null &&
                it.senderFingerprint != null &&
                senderFingerprint == it.senderFingerprint &&
                kotlin.math.abs(it.receivedAt - source.receivedAt.toEpochMilli()) <= DEDUP_WINDOW_MS
        }
        return when {
            exactFallback.size == 1 -> DeduplicationDecision.DUPLICATE
            exactFallback.size > 1 -> DeduplicationDecision.UNCERTAIN
            else -> DeduplicationDecision.UNCERTAIN
        }
    }

    private const val DEDUP_WINDOW_MS = 60_000L
}

/** Minimal durable-ledger projection required by the pure deduplication rules. */
internal data class ExistingSourceEvent(
    val eventId: String,
    val representation: String,
    val providerMessageId: String?,
    val eventFingerprint: String?,
    val receivedAt: Long,
    val uncertain: Boolean,
    val processed: Boolean,
    val senderFingerprint: String?,
    val physicalBindingId: String?,
)
