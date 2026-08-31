package com.riftweld.authenticator.security

import android.util.Base64
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.ParserProfile
import com.riftweld.authenticator.model.ProfileAssignment
import com.riftweld.authenticator.model.SourceProfile
import com.riftweld.authenticator.model.SourceSelectors
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant

/**
 * Verifies gateway-signed assignments before source workers can use them.
 * Local JSON is treated as untrusted state; only the gateway response and its
 * signature can authorize a profile.
 */
object AssignmentVerifier {
    private const val CLOCK_SKEW_TOLERANCE_SECONDS = 60L
    private const val MAX_ID_LENGTH = 128
    private const val MAX_LABEL_LENGTH = 256
    private const val MAX_SELECTOR_LENGTH = 512
    private const val MAX_MARKER_LENGTH = 256

    fun verify(
        assignment: ProfileAssignment,
        signingKeyBase64: String,
        expectedDeviceId: String,
        now: Instant = Instant.now(),
    ): Boolean {
        if (signingKeyBase64.isBlank() || expectedDeviceId.isBlank()) return false
        val profile = assignment.sourceProfile
        if (!bounded(assignment.assignmentId, MAX_ID_LENGTH) ||
            !bounded(assignment.signature, 16_384) ||
            assignment.deviceId != expectedDeviceId ||
            profile.assignedDeviceId != expectedDeviceId ||
            !assignment.expiresAt.isAfter(assignment.issuedAt) ||
            assignment.issuedAt.isAfter(now.plusSeconds(CLOCK_SKEW_TOLERANCE_SECONDS)) ||
            !assignment.expiresAt.isAfter(now) ||
            !isProfileWellFormed(profile, expectedDeviceId)
        ) return false

        return runCatching {
            val publicKey = KeyFactory.getInstance("Ed25519").generatePublic(
                X509EncodedKeySpec(Base64.decode(signingKeyBase64, Base64.DEFAULT)),
            )
            Signature.getInstance("Ed25519").run {
                initVerify(publicKey)
                update(signingPayload(assignment))
                verify(Base64.decode(assignment.signature, Base64.DEFAULT))
            }
        }.getOrDefault(false)
    }

    /** Reject duplicate identities rather than allowing configuration order to choose a winner. */
    fun validateAssignments(
        assignments: List<ProfileAssignment>,
        signingKeyBase64: String,
        expectedDeviceId: String,
        now: Instant = Instant.now(),
    ): Boolean {
        val assignmentIds = assignments.map { it.assignmentId }
        val profileIds = assignments.map { it.sourceProfile.sourceProfileId }
        return assignmentIds.size == assignmentIds.toSet().size &&
            profileIds.size == profileIds.toSet().size &&
            assignments.all { verify(it, signingKeyBase64, expectedDeviceId, now) }
    }

    /** Exposed for deterministic Android unit tests and response validation. */
    fun isProfileWellFormed(profile: SourceProfile, expectedDeviceId: String? = null): Boolean {
        if (expectedDeviceId != null && profile.assignedDeviceId != expectedDeviceId) return false
        if (!bounded(profile.sourceProfileId, MAX_ID_LENGTH) ||
            !bounded(profile.workspaceId, MAX_ID_LENGTH) ||
            !bounded(profile.identityId, MAX_ID_LENGTH) ||
            !bounded(profile.label, MAX_LABEL_LENGTH) ||
            !bounded(profile.physicalBindingId, MAX_ID_LENGTH) ||
            !bounded(profile.collisionDomainId, MAX_ID_LENGTH) ||
            !bounded(profile.assignedDeviceId, MAX_ID_LENGTH) ||
            profile.revision < 1 || !profile.enabled
        ) return false

        val selectors = profile.selectors
        if (!selectorsAreBounded(selectors)) return false
        val directSmsSelector = selectors.subscriptionId != null ||
            selectors.lineFingerprint != null ||
            selectors.sender != null ||
            selectors.bodyMarker != null ||
            selectors.partitionMarker != null
        val notificationFallbackSelector = selectors.packageName != null ||
            selectors.signingCertificateSha256 != null
        val hasPartitionSelector = when (profile.channel) {
            Channel.SMS -> selectors.subscriptionId != null ||
                selectors.lineFingerprint != null ||
                selectors.bodyMarker != null ||
                selectors.partitionMarker != null
            Channel.EMAIL -> selectors.recipient != null ||
                selectors.deliveredTo != null ||
                selectors.originalRecipient != null ||
                selectors.subjectMarker != null ||
                selectors.bodyMarker != null ||
                selectors.partitionMarker != null ||
                selectors.providerAttemptId != null
            Channel.PUSH_OTP -> selectors.bodyMarker != null ||
                selectors.subjectMarker != null ||
                selectors.partitionMarker != null ||
                selectors.providerAttemptId != null
        }

        val channelSelectorsValid = when (profile.channel) {
            Channel.SMS -> (directSmsSelector || notificationFallbackSelector) &&
                (!notificationFallbackSelector ||
                    (selectors.packageName != null && selectors.signingCertificateSha256 != null)) &&
                selectors.mailboxConnectionId == null
            Channel.EMAIL -> selectors.mailboxConnectionId != null &&
                selectors.packageName == null &&
                selectors.signingCertificateSha256 == null &&
                selectors.subscriptionId == null
            Channel.PUSH_OTP -> selectors.packageName != null &&
                selectors.signingCertificateSha256 != null &&
                selectors.mailboxConnectionId == null &&
                selectors.subscriptionId == null
        }
        val certificateValid = selectors.signingCertificateSha256 == null ||
            selectors.signingCertificateSha256.matches(Regex("[0-9a-fA-F]{64}"))
        val parser = profile.parser
        val parserValid = parser.codeMinLength in 4..8 &&
            parser.codeMaxLength in 4..8 &&
            parser.codeMinLength <= parser.codeMaxLength &&
            parser.requiredMarker?.let { bounded(it, MAX_MARKER_LENGTH) } != false &&
            parser.resendSemantics == "latest_attempt_wins"
        val timing = profile.timing
        val timingValid = timing.quietPeriodSeconds in 1..15 &&
            timing.deliveryWindowSeconds in 30..600 &&
            timing.queueTimeoutSeconds in 30..900 &&
            timing.maxChallengeLifetimeSeconds in 60..1800 &&
            timing.maxAttempts in 1..3 &&
            timing.sourceRetentionSeconds in 60..3600 &&
            timing.deliveryWindowSeconds <= timing.maxChallengeLifetimeSeconds
        return channelSelectorsValid && certificateValid && parserValid && timingValid &&
            (profile.routingMode.name != "PARTITIONED" || hasPartitionSelector)
    }

    private fun selectorsAreBounded(value: SourceSelectors): Boolean = listOf(
        value.subscriptionId,
        value.lineFingerprint,
        value.sender,
        value.recipient,
        value.deliveredTo,
        value.originalRecipient,
        value.subjectMarker,
        value.bodyMarker,
        value.packageName,
        value.signingCertificateSha256,
        value.providerAttemptId,
        value.partitionMarker,
        value.mailboxConnectionId,
    ).filterNotNull().all { bounded(it, MAX_SELECTOR_LENGTH) }

    private fun bounded(value: String, maxLength: Int): Boolean =
        value.isNotBlank() && value.length <= maxLength &&
            value.none { it == '\r' || it == '\n' || it == '\u0000' }

    private fun signingPayload(assignment: ProfileAssignment): ByteArray = canonicalJson(
        JSONObject()
            .put("assignment_id", assignment.assignmentId)
            .put("device_id", assignment.deviceId)
            .put("expires_at", assignment.expiresAt.toString())
            .put("issued_at", assignment.issuedAt.toString())
            .put("source_profile", profileJson(assignment.sourceProfile)),
    ).toByteArray(StandardCharsets.UTF_8)

    private fun profileJson(profile: SourceProfile): JSONObject = JSONObject()
        .put("source_profile_id", profile.sourceProfileId)
        .put("workspace_id", profile.workspaceId)
        .put("identity_id", profile.identityId)
        .put("label", profile.label)
        .put("channel", profile.channel.wireValue)
        .put("physical_binding_id", profile.physicalBindingId)
        .put("collision_domain_id", profile.collisionDomainId)
        .put("routing_mode", profile.routingMode.wireValue)
        .put("selectors", selectorsJson(profile.selectors))
        .put("parser", parserJson(profile.parser))
        .put("timing", timingJson(profile.timing))
        .put("revision", profile.revision)
        .put("enabled", profile.enabled)
        .put("assigned_device_id", profile.assignedDeviceId)

    private fun selectorsJson(value: SourceSelectors): JSONObject = JSONObject()
        .putOpt("subscription_id", value.subscriptionId)
        .putOpt("line_fingerprint", value.lineFingerprint)
        .putOpt("sender", value.sender)
        .putOpt("recipient", value.recipient)
        .putOpt("delivered_to", value.deliveredTo)
        .putOpt("original_recipient", value.originalRecipient)
        .putOpt("subject_marker", value.subjectMarker)
        .putOpt("body_marker", value.bodyMarker)
        .putOpt("package_name", value.packageName)
        .putOpt("signing_certificate_sha256", value.signingCertificateSha256)
        .putOpt("provider_attempt_id", value.providerAttemptId)
        .putOpt("partition_marker", value.partitionMarker)
        .putOpt("mailbox_connection_id", value.mailboxConnectionId)

    private fun parserJson(value: ParserProfile): JSONObject = JSONObject()
        .put("code_min_length", value.codeMinLength)
        .put("code_max_length", value.codeMaxLength)
        .putOpt("required_marker", value.requiredMarker)
        .put("marker_case_sensitive", value.markerCaseSensitive)
        .put("resend_semantics", value.resendSemantics)

    private fun timingJson(value: com.riftweld.authenticator.model.TimingPolicy): JSONObject = JSONObject()
        .put("quiet_period_seconds", value.quietPeriodSeconds)
        .put("delivery_window_seconds", value.deliveryWindowSeconds)
        .put("queue_timeout_seconds", value.queueTimeoutSeconds)
        .put("max_challenge_lifetime_seconds", value.maxChallengeLifetimeSeconds)
        .put("max_attempts", value.maxAttempts)
        .put("source_retention_seconds", value.sourceRetentionSeconds)

    private fun canonicalJson(value: Any?): String = when (value) {
        JSONObject.NULL, null -> "null"
        is JSONObject -> value.keys().asSequence().toList().sorted().joinToString(",", "{", "}") { key ->
            "${JSONObject.quote(key)}:${canonicalJson(value.get(key))}"
        }
        is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { index ->
            canonicalJson(value.get(index))
        }
        is Boolean, is Number -> value.toString()
        else -> JSONObject.quote(value.toString())
    }
}
