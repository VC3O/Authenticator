package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.ActiveChallenge
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.DeliveryAttempt
import com.riftweld.authenticator.model.OrderSource
import com.riftweld.authenticator.model.ParserProfile
import com.riftweld.authenticator.model.RoutingMode
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceCursor
import com.riftweld.authenticator.model.SourceProfile
import com.riftweld.authenticator.model.SourceSelectors
import com.riftweld.authenticator.model.TimingPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.Instant

class CandidateStabilizerTest {
    private val start = Instant.parse("2026-08-28T10:00:00Z")

    private val profile = SourceProfile(
        sourceProfileId = "profile",
        workspaceId = "workspace",
        identityId = "identity",
        label = "SMS",
        channel = Channel.SMS,
        physicalBindingId = "binding",
        collisionDomainId = "domain",
        routingMode = RoutingMode.EXCLUSIVE,
        selectors = SourceSelectors(sender = "+15550000002"),
        parser = ParserProfile(),
        timing = TimingPolicy(quietPeriodSeconds = 1),
        assignedDeviceId = "device",
    )

    private val challenge = ActiveChallenge(
        challengeId = "challenge",
        workspaceId = "workspace",
        runId = "run",
        identityId = "identity",
        sourceProfileId = "profile",
        physicalBindingId = "binding",
        collisionDomainId = "domain",
        targetService = "service",
        expectedTenantId = "tenant",
        expectedPrivilege = "standard",
        channel = Channel.SMS,
        issuedAt = start,
        expiresAt = start.plusSeconds(900),
        deliveryDeadline = start.plusSeconds(120),
        attempts = emptyList(),
        deviceId = "device",
        state = com.riftweld.authenticator.model.CapabilityState.WAITING,
    )

    private val attempt = DeliveryAttempt(
        attemptId = "attempt",
        attemptNumber = 1,
        state = "open",
        requestedAt = start,
        deliveryDeadline = start.plusSeconds(120),
        sourceBaseline = SourceCursor("sms", "0"),
        sourceBaselines = listOf(SourceCursor("sms", "0")),
    )

    private fun source(id: String, cursor: String): SourceCandidate = SourceCandidate(
        channel = Channel.SMS,
        sourceEventId = id,
        body = "Use code $cursor",
        physicalBindingId = "binding",
        sender = "+15550000002",
        sourceCursor = SourceCursor("sms", cursor),
        orderSource = OrderSource.SOURCE_CURSOR,
        orderValue = cursor,
        representation = "sms_direct",
        receivedAt = start.plusSeconds(cursor.toLong()),
        observedAt = start.plusSeconds(cursor.toLong()),
    )

    @Test
    fun newestReliablyOrderedCandidateIsSelectedAfterQuietPeriod() {
        val stabilizer = CandidateStabilizer()
        stabilizer.offer(challenge, attempt, profile, source("old", "1"), "111111", start)
        stabilizer.offer(challenge, attempt, profile, source("new", "2"), "222222", start.plusMillis(100))

        val resolution = stabilizer.drain(start.plusSeconds(2)).single()

        assertNull(resolution.reason)
        assertNotNull(resolution.selected)
        assertEquals("222222", resolution.selected?.otp)
    }

    @Test
    fun tiedCandidateOrderingFailsClosed() {
        val stabilizer = CandidateStabilizer()
        val first = source("a", "1")
        val tied = source("b", "1")
        stabilizer.offer(challenge, attempt, profile, first, "111111", start)
        stabilizer.offer(challenge, attempt, profile, tied, "222222", start)

        val resolution = stabilizer.drain(start.plusSeconds(2)).single()

        assertEquals("candidate ordering or source identity cannot be proven", resolution.reason)
        assertNull(resolution.selected)
    }

    @Test
    fun duplicateSourceEventIsNotAddedTwice() {
        val stabilizer = CandidateStabilizer()
        val candidate = source("same", "1")

        assertEquals(true, stabilizer.offer(challenge, attempt, profile, candidate, "111111", start))
        assertEquals(false, stabilizer.offer(challenge, attempt, profile, candidate, "111111", start))
    }
}
