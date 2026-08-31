package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.SourceCandidate
import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.Instant

class SourceEventDeduplicatorTest {
    private val receivedAt = Instant.parse("2026-08-28T10:00:00Z")
    private val senderFingerprint = "sender-fingerprint"

    private fun source(
        binding: String,
        representation: String,
        eventId: String,
        providerId: String?,
        offsetSeconds: Long = 0,
    ) = SourceCandidate(
        channel = Channel.SMS,
        sourceEventId = eventId,
        body = "Use code 123456",
        physicalBindingId = binding,
        sender = "+15550000002",
        providerMessageId = providerId,
        representation = representation,
        receivedAt = receivedAt.plusSeconds(offsetSeconds),
        observedAt = receivedAt.plusSeconds(offsetSeconds),
    )

    private fun ledgerEvent(
        binding: String,
        representation: String,
        eventId: String,
        providerId: String?,
        offsetSeconds: Long = 0,
    ) = ExistingSourceEvent(
        eventId = eventId,
        representation = representation,
        providerMessageId = providerId,
        eventFingerprint = "event-$eventId",
        receivedAt = receivedAt.plusSeconds(offsetSeconds).toEpochMilli(),
        uncertain = false,
        processed = true,
        senderFingerprint = senderFingerprint,
        physicalBindingId = binding,
    )

    @Test
    fun directSmsAndMatchingNotificationAreOneEventOnTheSameBinding() {
        val notification = source("sim-a", "notification", "notification-1", "notification-key")
        val direct = ledgerEvent("sim-a", "sms_direct", "sms-1", "sms-row-1")

        assertEquals(
            DeduplicationDecision.DUPLICATE,
            SourceEventDeduplicator.relationship(notification, senderFingerprint, listOf(direct)),
        )
    }

    @Test
    fun identicalRepresentationsWithoutStableIdentityFailClosed() {
        val second = source("sim-a", "sms_direct", "sms-2", providerId = null)
        val first = ledgerEvent("sim-a", "sms_direct", "sms-1", providerId = null)

        assertEquals(
            DeduplicationDecision.UNCERTAIN,
            SourceEventDeduplicator.relationship(second, senderFingerprint, listOf(first)),
        )
    }

    @Test
    fun sameContentOnAnotherBindingIsNotCollapsed() {
        val notification = source("sim-b", "notification", "notification-b", "notification-key")
        val directOnOtherSim = ledgerEvent("sim-a", "sms_direct", "sms-a", "sms-row-a")

        assertEquals(
            DeduplicationDecision.ACCEPT,
            SourceEventDeduplicator.relationship(notification, senderFingerprint, listOf(directOnOtherSim)),
        )
    }

    @Test
    fun multiplePossibleDirectRowsRemainUncertain() {
        val notification = source("sim-a", "notification", "notification-1", "notification-key")
        val directRows = listOf(
            ledgerEvent("sim-a", "sms_direct", "sms-1", "sms-row-1"),
            ledgerEvent("sim-a", "sms_direct", "sms-2", "sms-row-2", offsetSeconds = 1),
        )

        assertEquals(
            DeduplicationDecision.UNCERTAIN,
            SourceEventDeduplicator.relationship(notification, senderFingerprint, directRows),
        )
    }
}
