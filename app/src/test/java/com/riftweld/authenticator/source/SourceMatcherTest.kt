package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.RoutingMode
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceProfile
import com.riftweld.authenticator.model.SourceSelectors
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SourceMatcherTest {
    private val certificate = "a".repeat(64)

    private fun smsProfile(): SourceProfile = SourceProfile(
        sourceProfileId = "sms-profile",
        workspaceId = "workspace",
        identityId = "identity",
        label = "SMS",
        channel = Channel.SMS,
        physicalBindingId = "sms-binding",
        collisionDomainId = "sms-domain",
        routingMode = RoutingMode.EXCLUSIVE,
        selectors = SourceSelectors(
            subscriptionId = "7",
            sender = "+15550000002",
            packageName = "com.example.sms",
            signingCertificateSha256 = certificate,
        ),
        assignedDeviceId = "device",
    )

    @Test
    fun directSmsUsesSimIdentityAndDoesNotRequireFallbackPackageFacts() {
        val source = SourceCandidate(
            channel = Channel.SMS,
            sourceEventId = "direct",
            body = "Use code 123456",
            physicalBindingId = "sms-binding",
            subscriptionId = "7",
            sender = "+15550000002",
            representation = "sms_direct",
        )

        assertTrue(SourceMatcher.matches(source, smsProfile()))
    }

    @Test
    fun notificationFallbackUsesPackageAndCertificateWithoutInventingSimIdentity() {
        val source = SourceCandidate(
            channel = Channel.SMS,
            sourceEventId = "notification",
            body = "Use code 123456",
            physicalBindingId = "sms-binding",
            sender = "+15550000002",
            packageName = "com.example.sms",
            signingCertificateSha256 = certificate,
            representation = "notification",
        )

        assertTrue(SourceMatcher.matches(source, smsProfile()))
    }

    @Test
    fun notificationWithoutAnAllowlistedFallbackIsRejected() {
        val source = SourceCandidate(
            channel = Channel.SMS,
            sourceEventId = "notification",
            body = "Use code 123456",
            physicalBindingId = "sms-binding",
            subscriptionId = "7",
            representation = "notification",
        )

        assertFalse(SourceMatcher.matches(source, smsProfile()))
    }

    @Test
    fun pushOtpRequiresNotificationRepresentationAndPackageProof() {
        val profile = smsProfile().copy(
            sourceProfileId = "push-profile",
            physicalBindingId = "push-binding",
            channel = Channel.PUSH_OTP,
            selectors = SourceSelectors(
                packageName = "com.example.authenticator",
                signingCertificateSha256 = certificate,
            ),
        )
        val direct = SourceCandidate(
            channel = Channel.PUSH_OTP,
            sourceEventId = "direct",
            body = "Use code 123456",
            physicalBindingId = "push-binding",
            packageName = "com.example.authenticator",
            signingCertificateSha256 = certificate,
            representation = "sms_direct",
        )
        val notification = direct.copy(representation = "notification")

        assertFalse(SourceMatcher.matches(direct, profile))
        assertTrue(SourceMatcher.matches(notification, profile))
    }
}
