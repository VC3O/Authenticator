package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.DeliveryAttempt
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceCursor
import java.time.Instant

enum class OrderingResult {
    NEWER,
    OLDER,
    TIED,
    UNKNOWN,
}

enum class BaselineResult {
    FRESH,
    STALE,
    UNPROVABLE,
}

/** Strict comparisons for source cursors and candidate recency. */
object SourceOrdering {
    fun compareCandidates(first: SourceCandidate, second: SourceCandidate): OrderingResult {
        if (first.sourceEventId == second.sourceEventId) return OrderingResult.TIED
        if (first.providerAttemptId != null && second.providerAttemptId != null &&
            first.providerAttemptId != second.providerAttemptId
        ) return OrderingResult.UNKNOWN

        val firstCursor = first.sourceCursor
        val secondCursor = second.sourceCursor
        if (firstCursor != null && secondCursor != null && firstCursor.kind == secondCursor.kind) {
            if (!firstCursor.reliable || !secondCursor.reliable) return OrderingResult.UNKNOWN
            return compareCursor(firstCursor, secondCursor)
        }
        if (first.orderSource == second.orderSource &&
            first.orderValue.isNotBlank() && second.orderValue.isNotBlank()
        ) {
            return compareValue(first.orderValue, second.orderValue)
        }
        // Observation time is useful only when both candidates explicitly
        // declare it as their ordering source.  Arrival order alone is never
        // silently promoted to a trustworthy provider order.
        if (first.orderSource == com.riftweld.authenticator.model.OrderSource.OBSERVED_AT &&
            second.orderSource == com.riftweld.authenticator.model.OrderSource.OBSERVED_AT
        ) {
            return compareInstants(first.observedAt, second.observedAt)
        }
        return OrderingResult.UNKNOWN
    }

    fun baseline(candidate: SourceCandidate, attempt: DeliveryAttempt): BaselineResult {
        val cursor = candidate.sourceCursor
        if (cursor != null) {
            val baselines = attempt.sourceBaselines.ifEmpty { listOf(attempt.sourceBaseline) }
            val baseline = baselines.firstOrNull { it.kind == cursor.kind }
                ?: return BaselineResult.UNPROVABLE
            if (!baseline.reliable || !cursor.reliable) return BaselineResult.UNPROVABLE
            val comparison = compareCursor(cursor, baseline)
            if (comparison == OrderingResult.NEWER) return BaselineResult.FRESH
            if (comparison == OrderingResult.OLDER || comparison == OrderingResult.TIED) {
                return BaselineResult.STALE
            }
        }
        // A provider cursor of another kind cannot be compared safely.  A
        // source observation after the request is not enough to prove it was
        // delivered after the high-water mark.
        return BaselineResult.UNPROVABLE
    }

    fun compareCursor(first: SourceCursor, second: SourceCursor): OrderingResult {
        if (first.kind != second.kind) return OrderingResult.UNKNOWN
        return when (first.kind) {
            "imap" -> compareImapValues(first.value, second.value)
            else -> compareValue(first.value, second.value)
        }
    }

    private fun compareImapValues(first: String, second: String): OrderingResult {
        val firstParts = first.split(":", limit = 2)
        val secondParts = second.split(":", limit = 2)
        if (firstParts.size != 2 || secondParts.size != 2) return OrderingResult.UNKNOWN
        val firstValidity = firstParts[0].toLongOrNull() ?: return OrderingResult.UNKNOWN
        val secondValidity = secondParts[0].toLongOrNull() ?: return OrderingResult.UNKNOWN
        if (firstValidity != secondValidity) return OrderingResult.UNKNOWN
        return compareValue(firstParts[1], secondParts[1])
    }

    private fun compareValue(first: String, second: String): OrderingResult {
        val firstNumber = first.toLongOrNull()
        val secondNumber = second.toLongOrNull()
        return if (firstNumber != null && secondNumber != null) {
            when {
                firstNumber > secondNumber -> OrderingResult.NEWER
                firstNumber < secondNumber -> OrderingResult.OLDER
                else -> OrderingResult.TIED
            }
        } else {
            when {
                first > second -> OrderingResult.NEWER
                first < second -> OrderingResult.OLDER
                else -> OrderingResult.TIED
            }
        }
    }

    private fun compareInstants(first: Instant, second: Instant): OrderingResult = when {
        first.isAfter(second) -> OrderingResult.NEWER
        first.isBefore(second) -> OrderingResult.OLDER
        else -> OrderingResult.TIED
    }
}
