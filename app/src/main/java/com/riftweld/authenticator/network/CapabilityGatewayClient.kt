package com.riftweld.authenticator.network

import com.riftweld.authenticator.model.ActiveChallenge
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.DeviceHeartbeat
import com.riftweld.authenticator.model.LocalConfiguration
import com.riftweld.authenticator.model.MatchFacts
import com.riftweld.authenticator.model.OrderSource
import com.riftweld.authenticator.model.ProfileAssignment
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceCursor
import com.riftweld.authenticator.model.SourceCursorReport
import com.riftweld.authenticator.security.AssignmentVerifier
import com.riftweld.authenticator.security.DeviceIdentity
import com.riftweld.authenticator.security.SecureStore
import com.riftweld.authenticator.source.OtpParser
import com.riftweld.authenticator.source.ParseStatus
import com.riftweld.authenticator.source.SourceMatcher
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.nio.charset.StandardCharsets
import java.time.Instant
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

class GatewayException(
    val statusCode: Int,
    message: String,
    val errorCode: String? = null,
) : Exception(message)

/** Reference v2 client used by the Android source workers. */
class CapabilityGatewayClient(
    private val configuration: LocalConfiguration,
    private val secureStore: SecureStore,
    private val identity: DeviceIdentity = DeviceIdentity(),
) {
    private val registrationLock = Any()

    fun hasDeviceToken(): Boolean = !secureStore.deviceToken().isNullOrBlank()

    fun clearRegistration() = secureStore.clearEnrollmentState()

    /** Enrolls this Keystore identity with a one-use gateway token. */
    fun enroll(oneUseToken: String) {
        require(configuration.configured) { "HTTPS gateway, pinned CA and device ID are required" }
        require(oneUseToken.isNotBlank()) { "one-use enrollment token is required" }
        val response = request(
            method = "POST",
            path = "/v2/devices/enroll",
            body = JSONObject()
                .put("device_id", configuration.deviceId)
                .put("csr_pem", identity.certificateSigningRequest(configuration.deviceId)),
            enrollmentToken = oneUseToken,
            requireClientCertificate = false,
        )
        val token = response.optString("device_token").takeIf { it.isNotBlank() }
            ?: throw GatewayException(502, "gateway enrollment response is incomplete")
        secureStore.setDeviceToken(token)
        val chain = response.optString("device_certificate_chain_pem")
        val serial = response.optString("device_certificate_serial")
        val expiresAt = response.optString("device_certificate_expires_at")
        val fingerprint = response.optString("device_certificate_fingerprint_sha256")
        val assignmentSigningKey = response.optString("assignment_signing_public_key_base64")
        if (chain.isBlank() || serial.isBlank() || expiresAt.isBlank() || fingerprint.isBlank() || assignmentSigningKey.isBlank()) {
            throw GatewayException(502, "gateway enrollment response is incomplete")
        }
        secureStore.storeDeviceCredential(
            token = token,
            chainPem = chain,
            serial = serial,
            expiresAt = expiresAt,
            fingerprintSha256 = fingerprint,
            assignmentSigningKey = assignmentSigningKey,
        )
        // The caller supplied token is deliberately never persisted.
    }

    fun rotateCertificate(idempotencyKey: String): String {
        require(hasDeviceToken()) { "device enrollment is required before certificate rotation" }
        val response = request(
            method = "POST",
            path = "/v2/devices/${encode(configuration.deviceId)}/certificate/rotate",
            body = JSONObject()
                .put("csr_pem", identity.certificateSigningRequest(configuration.deviceId))
                .put("idempotency_key", idempotencyKey),
        )
        val chain = response.optString("device_certificate_chain_pem")
        val serial = response.optString("device_certificate_serial")
        val expiresAt = response.optString("device_certificate_expires_at")
        val fingerprint = response.optString("device_certificate_fingerprint_sha256")
        val token = response.optString("device_token")
        val assignmentSigningKey = response.optString("assignment_signing_public_key_base64")
        if (chain.isBlank() || serial.isBlank() || expiresAt.isBlank() || fingerprint.isBlank() || token.isBlank() || assignmentSigningKey.isBlank()) {
            throw GatewayException(502, "gateway certificate rotation response is incomplete")
        }
        secureStore.storeDeviceCredential(
            token = token,
            chainPem = chain,
            serial = serial,
            expiresAt = expiresAt,
            fingerprintSha256 = fingerprint,
            assignmentSigningKey = assignmentSigningKey,
        )
        return token
    }

    fun ensureEnrolled() {
        synchronized(registrationLock) {
            require(hasDeviceToken()) { "local setup must complete one-use gateway enrollment" }
            val expiry = secureStore.get("device_certificate_expires_at")?.let {
                runCatching { Instant.parse(it) }.getOrNull()
            }
            if (expiry == null || expiry.isBefore(Instant.now().plusSeconds(24 * 60 * 60))) {
                rotateCertificate("certificate-rotation-${configuration.deviceId}-${expiry ?: "missing"}")
            }
        }
    }

    fun heartbeat(heartbeat: DeviceHeartbeat) {
        ensureEnrolled()
        request(
            method = "POST",
            path = "/v2/devices/${encode(configuration.deviceId)}/heartbeat",
            body = heartbeatJson(heartbeat),
        )
    }

    /** Advances a binding high-water mark without sending source content. */
    fun reportSourceCursor(report: SourceCursorReport) {
        ensureEnrolled()
        require(report.physicalBindingId.isNotBlank()) { "source binding is required" }
        require(report.sourceCursor.isWellFormed()) { "source cursor is malformed" }
        request(
            method = "POST",
            path = "/v2/devices/${encode(configuration.deviceId)}/source-cursors",
            body = JSONObject()
                .put("physical_binding_id", report.physicalBindingId)
                .put("channel", report.channel.wireValue)
                .put("source_cursor", cursorJson(report.sourceCursor))
                .put(
                    "idempotency_key",
                    "cursor-${secureStore.fingerprint(
                        "${configuration.deviceId}|${report.physicalBindingId}|${report.channel.wireValue}|" +
                            "${report.sourceCursor.kind}|${report.sourceCursor.value}",
                    )}",
                ),
        )
    }

    fun profileAssignments(): List<ProfileAssignment> {
        ensureEnrolled()
        val response = request(
            method = "GET",
            path = "/v2/devices/${encode(configuration.deviceId)}/profiles",
        )
        val assignmentSigningKey = response.optString("assignment_signing_public_key_base64")
            .takeIf { it.isNotBlank() }
            ?: throw GatewayException(502, "gateway profile response is missing its signing key")
        val values = response.optJSONArray("assignments")
            ?: throw GatewayException(502, "gateway profile response is missing assignments")
        val parsed = buildList {
            for (index in 0 until values.length()) {
                val value = values.optJSONObject(index)
                    ?: throw GatewayException(502, "gateway returned a malformed profile assignment")
                parseAssignment(value, assignmentSigningKey)?.let(::add)
                    ?: throw GatewayException(502, "gateway returned an invalid profile assignment")
            }
        }
        if (!AssignmentVerifier.validateAssignments(parsed, assignmentSigningKey, configuration.deviceId)) {
            throw GatewayException(502, "gateway returned conflicting profile assignments")
        }
        secureStore.put("assignment_signing_public_key_base64", assignmentSigningKey)
        return parsed
    }

    fun pendingChallenges(): List<ActiveChallenge> {
        ensureEnrolled()
        val response = request(
            method = "GET",
            path = "/v2/devices/${encode(configuration.deviceId)}/pending",
        )
        val values = response.optJSONArray("challenges")
            ?: throw GatewayException(502, "gateway pending response is missing challenges")
        return buildList {
            for (index in 0 until values.length()) {
                val challenge = parseChallenge(values.optJSONObject(index))
                    ?: throw GatewayException(502, "gateway returned a malformed challenge")
                add(challenge)
            }
        }
    }

    fun submitOtp(
        challenge: ActiveChallenge,
        attemptId: String,
        source: SourceCandidate,
        otp: String,
        profile: com.riftweld.authenticator.model.SourceProfile,
    ) {
        ensureEnrolled()
        require(source.channel == challenge.channel) { "source channel does not match challenge" }
        require(source.physicalBindingId == profile.physicalBindingId) {
            "source physical binding does not match the assigned profile"
        }
        require(source.sourceProfileId == null || source.sourceProfileId == profile.sourceProfileId) {
            "source profile does not match the assigned profile"
        }
        require(SourceMatcher.matches(source, profile)) {
            "source representation or identity does not match the assigned profile"
        }
        require(attemptId in challenge.attempts.map { it.attemptId }) {
            "delivery attempt is not part of the challenge"
        }
        require(OtpParser.parse(otp, profile.parser).let { it.status == ParseStatus.MATCHED && it.code == otp }) {
            "OTP does not satisfy the assigned parser profile"
        }
        val receivedAt = source.receivedAt
        val calculatedSourceExpiry = minOf(
            challenge.expiresAt,
            receivedAt.plusSeconds(profile.timing.sourceRetentionSeconds.toLong()),
        )
        // A caller/provider timestamp can never extend retention.  In
        // particular, an old IMAP message must expire from mailbox arrival,
        // not from the time this worker happened to observe it.
        val sourceExpiresAt = minOf(source.sourceExpiresAt ?: calculatedSourceExpiry, calculatedSourceExpiry)
        val orderSource = source.orderSource
        val orderValue = source.orderValue.ifBlank {
            when (orderSource) {
                OrderSource.OBSERVED_AT -> receivedAt.toString()
                OrderSource.SOURCE_CURSOR -> source.sourceCursor?.value ?: ""
                else -> source.providerAttemptId ?: ""
            }
        }
        val facts = matchFacts(source, profile)
        val body = JSONObject()
            .put("challenge_id", challenge.challengeId)
            .put("attempt_id", attemptId)
            .put("device_id", configuration.deviceId)
            .put("source_profile_id", profile.sourceProfileId)
            .put("physical_binding_id", profile.physicalBindingId)
            .put("channel", source.channel.wireValue)
            .put("representation", source.representation)
            .put("source_event_id", source.sourceEventId)
            // This is the only write-only secret field.  It is not copied to
            // logs, UI state, event metadata, or ordinary local preferences.
            .put("otp", otp)
            .put("received_at", receivedAt.toString())
            .put("source_expires_at", sourceExpiresAt.toString())
            .putOpt("provider_attempt_id", source.providerAttemptId)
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
            .putOpt("provider_message_id", source.providerMessageId)
            .putOpt("source_cursor", source.sourceCursor?.let(::cursorJson))
            .put("match_facts", matchFactsJson(facts, orderSource, orderValue))
            .put(
                "idempotency_key",
                "candidate-${secureStore.fingerprint("${challenge.challengeId}|$attemptId|${source.sourceEventId}")}",
            )
        request(
            method = "POST",
            path = "/v2/devices/${encode(configuration.deviceId)}/candidates",
            body = body,
        )
    }

    fun reportAmbiguous(challenge: ActiveChallenge, attemptId: String, reason: String) {
        ensureEnrolled()
        request(
            method = "POST",
            path = "/v2/devices/${encode(configuration.deviceId)}/challenges/${encode(challenge.challengeId)}/ambiguous",
            body = JSONObject()
                .put("attempt_id", attemptId)
                .put("reason", reason.take(160))
                .put("idempotency_key", "ambiguous-${challenge.challengeId}-$attemptId"),
        )
    }

    private fun matchFacts(
        source: SourceCandidate,
        profile: com.riftweld.authenticator.model.SourceProfile,
    ): MatchFacts {
        val selectors = profile.selectors
        val recipientValues = (listOf(source.recipient, source.deliveredTo, source.originalRecipient) + source.recipientAddresses)
            .filterNotNull()
            .map { it.lowercase() }
        val configuredRecipients = listOf(selectors.recipient, selectors.deliveredTo, selectors.originalRecipient)
            .filterNotNull()
            .map { it.lowercase() }
        val recipientMatch = configuredRecipients.isEmpty() ||
            recipientValues.any { it in configuredRecipients }
        val bodyMatch = selectors.bodyMarker == null || containsMarker(
            source.body,
            selectors.bodyMarker,
            profile.parser.markerCaseSensitive,
        )
        val subjectMatch = selectors.subjectMarker == null || containsMarker(
            source.subject.orEmpty(),
            selectors.subjectMarker,
            profile.parser.markerCaseSensitive,
        )
        val partitionMatch = SourceMatcher.partitionEvidence(source, profile) != null
        return MatchFacts(
            physicalBindingMatch = source.physicalBindingId == profile.physicalBindingId,
            sourceProfileMatch = source.sourceProfileId == null || source.sourceProfileId == profile.sourceProfileId,
            subscriptionMatch = selectors.subscriptionId?.let { source.subscriptionId == it },
            lineFingerprintMatch = selectors.lineFingerprint?.let { source.lineFingerprint == it },
            senderMatch = selectors.sender?.let { source.sender?.equals(it, ignoreCase = true) == true },
            recipientMatch = recipientMatch,
            mailboxConnectionMatch = selectors.mailboxConnectionId?.let { source.mailboxConnectionId == it },
            subjectMarkerMatch = subjectMatch,
            bodyMarkerMatch = bodyMatch,
            partitionMatch = partitionMatch,
            packageMatch = selectors.packageName?.let { source.packageName == it },
            certificateMatch = selectors.signingCertificateSha256?.let { source.signingCertificateSha256.equals(it, ignoreCase = true) },
            providerAttemptMatch = selectors.providerAttemptId?.let { source.providerAttemptId == it },
            timestampValid = !source.receivedAt.isAfter(Instant.now().plusSeconds(5)) &&
                !(source.sourceExpiresAt?.isBefore(Instant.now()) ?: false),
            orderSource = source.orderSource,
            orderValue = source.orderValue.ifBlank { source.receivedAt.toString() },
        )
    }

    private fun heartbeatJson(value: DeviceHeartbeat): JSONObject = JSONObject()
        .put("device_id", value.deviceId)
        .put("connectivity", value.connectivity)
        .put("battery_percent", value.batteryPercent)
        .put("charging", value.charging)
        .put("app_version", value.appVersion)
        .put("granted_permissions", JSONObject(value.grantedPermissions))
        .put("profiles", JSONArray().also { array -> value.profiles.forEach { profile -> array.put(readinessJson(profile)) } })
        .put("clock_skew_seconds", value.clockSkewSeconds)
        .put("battery_optimization_exempt", value.batteryOptimizationExempt)
        .put("notification_access_granted", value.notificationAccessGranted)
        .put("read_sms_granted", value.readSmsGranted)
        .put("idempotency_key", value.idempotencyKey)

    private fun readinessJson(value: com.riftweld.authenticator.model.ProfileReadiness): JSONObject = JSONObject()
        .put("source_profile_id", value.sourceProfileId)
        .put("revision", value.revision)
        .put("ready", value.ready)
        .putOpt("reason", value.reason)
        .putOpt("last_source_event_at", value.lastSourceEventAt?.toString())

    private fun cursorJson(value: SourceCursor): JSONObject = JSONObject()
        .put("kind", value.kind)
        .put("value", value.value)
        .put("reliable", value.reliable)

    private fun matchFactsJson(value: MatchFacts, orderSource: OrderSource, orderValue: String): JSONObject = JSONObject()
        .put("physical_binding_match", value.physicalBindingMatch)
        .put("source_profile_match", value.sourceProfileMatch)
        .putOpt("subscription_match", value.subscriptionMatch)
        .putOpt("line_fingerprint_match", value.lineFingerprintMatch)
        .putOpt("sender_match", value.senderMatch)
        .putOpt("recipient_match", value.recipientMatch)
        .putOpt("mailbox_connection_match", value.mailboxConnectionMatch)
        .putOpt("subject_marker_match", value.subjectMarkerMatch)
        .putOpt("body_marker_match", value.bodyMarkerMatch)
        .putOpt("partition_match", value.partitionMatch)
        .putOpt("package_match", value.packageMatch)
        .putOpt("certificate_match", value.certificateMatch)
        .putOpt("provider_attempt_match", value.providerAttemptMatch)
        .put("timestamp_valid", value.timestampValid)
        .put("order_source", orderSource.wireValue)
        .put("order_value", orderValue)

    private fun parseAssignment(value: JSONObject?, signingKeyBase64: String): ProfileAssignment? {
        if (value == null) return null
        return try {
            val profile = parseProfile(value.getJSONObject("source_profile")) ?: return null
            val assignment = ProfileAssignment(
                assignmentId = value.getString("assignment_id"),
                deviceId = value.getString("device_id"),
                issuedAt = Instant.parse(value.getString("issued_at")),
                expiresAt = Instant.parse(value.getString("expires_at")),
                signature = value.getString("signature"),
                sourceProfile = profile,
            )
            val now = Instant.now()
            if (assignment.deviceId != configuration.deviceId ||
                profile.assignedDeviceId != configuration.deviceId ||
                !AssignmentVerifier.isProfileWellFormed(profile, configuration.deviceId) ||
                !assignment.expiresAt.isAfter(assignment.issuedAt) ||
                assignment.issuedAt.isAfter(now.plusSeconds(CLOCK_SKEW_TOLERANCE_SECONDS)) ||
                !assignment.expiresAt.isAfter(now) ||
                !AssignmentVerifier.verify(assignment, signingKeyBase64, configuration.deviceId, now)
            ) return null
            assignment
        } catch (_: Exception) {
            null
        }
    }

    private fun parseProfile(value: JSONObject): com.riftweld.authenticator.model.SourceProfile? {
        return try {
            val selectors = value.getJSONObject("selectors")
            val parser = value.getJSONObject("parser")
            val timing = value.getJSONObject("timing")
            com.riftweld.authenticator.model.SourceProfile(
                sourceProfileId = value.getString("source_profile_id"),
                workspaceId = value.getString("workspace_id"),
                identityId = value.getString("identity_id"),
                label = value.getString("label"),
                channel = Channel.fromWire(value.getString("channel")) ?: return null,
                physicalBindingId = value.getString("physical_binding_id"),
                collisionDomainId = value.getString("collision_domain_id"),
                routingMode = com.riftweld.authenticator.model.RoutingMode.fromWire(value.getString("routing_mode"))
                    ?: return null,
                selectors = selectorsFromJson(selectors),
                parser = com.riftweld.authenticator.model.ParserProfile(
                    codeMinLength = parser.optInt("code_min_length", 4),
                    codeMaxLength = parser.optInt("code_max_length", 8),
                    requiredMarker = parser.optString("required_marker").takeIf { it.isNotBlank() },
                    markerCaseSensitive = parser.optBoolean("marker_case_sensitive", false),
                    resendSemantics = parser.optString("resend_semantics", "latest_attempt_wins"),
                ),
                timing = com.riftweld.authenticator.model.TimingPolicy(
                    quietPeriodSeconds = timing.optInt("quiet_period_seconds", 5),
                    deliveryWindowSeconds = timing.optInt("delivery_window_seconds", 120),
                    queueTimeoutSeconds = timing.optInt("queue_timeout_seconds", 300),
                    maxChallengeLifetimeSeconds = timing.optInt("max_challenge_lifetime_seconds", 900),
                    maxAttempts = timing.optInt("max_attempts", 3),
                    sourceRetentionSeconds = timing.optInt("source_retention_seconds", 600),
                ),
                revision = value.optInt("revision", 1),
                enabled = value.optBoolean("enabled", true),
                assignedDeviceId = value.getString("assigned_device_id"),
            )
                .takeIf(::profileIsWellFormed)
        } catch (_: Exception) {
            null
        }
    }

    private fun profileIsWellFormed(profile: com.riftweld.authenticator.model.SourceProfile): Boolean {
        return AssignmentVerifier.isProfileWellFormed(profile, configuration.deviceId)
    }

    private fun selectorsFromJson(value: JSONObject) = com.riftweld.authenticator.model.SourceSelectors(
        subscriptionId = value.optString("subscription_id").takeIf { it.isNotBlank() },
        lineFingerprint = value.optString("line_fingerprint").takeIf { it.isNotBlank() },
        sender = value.optString("sender").takeIf { it.isNotBlank() },
        recipient = value.optString("recipient").takeIf { it.isNotBlank() },
        deliveredTo = value.optString("delivered_to").takeIf { it.isNotBlank() },
        originalRecipient = value.optString("original_recipient").takeIf { it.isNotBlank() },
        subjectMarker = value.optString("subject_marker").takeIf { it.isNotBlank() },
        bodyMarker = value.optString("body_marker").takeIf { it.isNotBlank() },
        packageName = value.optString("package_name").takeIf { it.isNotBlank() },
        signingCertificateSha256 = value.optString("signing_certificate_sha256").takeIf { it.isNotBlank() },
        providerAttemptId = value.optString("provider_attempt_id").takeIf { it.isNotBlank() },
        partitionMarker = value.optString("partition_marker").takeIf { it.isNotBlank() },
        mailboxConnectionId = value.optString("mailbox_connection_id").takeIf { it.isNotBlank() },
    )

    private fun parseChallenge(value: JSONObject?): ActiveChallenge? {
        if (value == null) return null
        return try {
            val attemptsJson = value.optJSONArray("attempts") ?: JSONArray()
            val attempts = buildList {
                for (index in 0 until attemptsJson.length()) {
                    val item = attemptsJson.getJSONObject(index)
                    val baseline = item.getJSONObject("source_baseline")
                    val baselineKind = baseline.getString("kind")
                    val baselineValue = baseline.getString("value")
                    if (!SourceCursor(baselineKind, baselineValue).isWellFormed()) {
                        throw IllegalArgumentException("invalid source baseline")
                    }
                    val baselinesJson = item.optJSONArray("source_baselines")
                    val baselines = if (baselinesJson == null) {
                        listOf(
                            SourceCursor(
                                kind = baselineKind,
                                value = baselineValue,
                                reliable = baseline.optBoolean("reliable", true),
                            ),
                        )
                    } else {
                        buildList {
                            for (baselineIndex in 0 until baselinesJson.length()) {
                                val value = baselinesJson.getJSONObject(baselineIndex)
                                val cursor = SourceCursor(
                                    kind = value.getString("kind"),
                                    value = value.getString("value"),
                                    reliable = value.optBoolean("reliable", true),
                                )
                                if (!cursor.isWellFormed()) throw IllegalArgumentException("invalid source baseline")
                                add(cursor)
                            }
                        }.ifEmpty { throw IllegalArgumentException("source baselines are empty") }
                    }
                    if (baselines.none { it.kind == baselineKind && it.value == baselineValue }) {
                        throw IllegalArgumentException("primary source baseline is missing")
                    }
                    val attemptState = item.getString("state")
                    if (attemptState !in VALID_ATTEMPT_STATES) throw IllegalArgumentException("unknown delivery attempt state")
                    val candidateCount = item.optInt("candidate_count", 0)
                    if (candidateCount < 0) throw IllegalArgumentException("negative candidate count")
                    val attemptNumber = item.getInt("attempt_number")
                    if (attemptNumber != index + 1) throw IllegalArgumentException("delivery attempts are not ordered")
                    if (item.getString("attempt_id").isBlank()) throw IllegalArgumentException("delivery attempt ID is blank")
                    add(
                        com.riftweld.authenticator.model.DeliveryAttempt(
                            attemptId = item.getString("attempt_id"),
                            attemptNumber = attemptNumber,
                            state = attemptState,
                            requestedAt = Instant.parse(item.getString("requested_at")),
                            deliveryDeadline = Instant.parse(item.getString("delivery_deadline")),
                            sourceBaseline = SourceCursor(
                                kind = baselineKind,
                                value = baselineValue,
                                reliable = baseline.optBoolean("reliable", true),
                            ),
                            sourceBaselines = baselines,
                            supersedesAttemptId = item.optString("supersedes_attempt_id").takeIf { it.isNotBlank() },
                            candidateCount = candidateCount,
                            selectedSourceEventId = item.optString("selected_source_event_id").takeIf { it.isNotBlank() },
                        ),
                    )
                }
            }
            ActiveChallenge(
                challengeId = value.getString("challenge_id"),
                workspaceId = value.getString("workspace_id"),
                runId = value.getString("run_id"),
                identityId = value.getString("identity_id"),
                sourceProfileId = value.getString("source_profile_id"),
                physicalBindingId = value.getString("physical_binding_id"),
                collisionDomainId = value.getString("collision_domain_id"),
                targetService = value.getString("target_service"),
                expectedTenantId = value.getString("expected_tenant_id"),
                expectedPrivilege = value.getString("expected_privilege"),
                channel = Channel.fromWire(value.getString("channel")) ?: return null,
                issuedAt = Instant.parse(value.getString("issued_at")),
                expiresAt = Instant.parse(value.getString("expires_at")),
                deliveryDeadline = value.optString("delivery_deadline").takeIf { it.isNotBlank() }?.let(Instant::parse),
                queuePosition = if (value.has("queue_position") && !value.isNull("queue_position")) value.getInt("queue_position") else null,
                queueDeadline = value.optString("queue_deadline").takeIf { it.isNotBlank() }?.let(Instant::parse),
                attempts = attempts,
                deviceId = value.optString("device_id").takeIf { it.isNotBlank() },
                state = com.riftweld.authenticator.model.CapabilityState.fromWire(value.optString("state"))
                    ?: return null,
            ).also { challenge ->
                if (challenge.deviceId != null && challenge.deviceId != configuration.deviceId) return null
                if (challenge.queuePosition != null && challenge.queuePosition < 1) return null
                if (listOf(
                        challenge.challengeId,
                        challenge.workspaceId,
                        challenge.runId,
                        challenge.identityId,
                        challenge.sourceProfileId,
                        challenge.physicalBindingId,
                        challenge.collisionDomainId,
                        challenge.targetService,
                        challenge.expectedTenantId,
                        challenge.expectedPrivilege,
                    ).any(String::isBlank)
                ) throw IllegalArgumentException("challenge contains a blank required field")
                if (!challenge.expiresAt.isAfter(challenge.issuedAt)) throw IllegalArgumentException("challenge expiry is invalid")
                if (challenge.deliveryDeadline != null && challenge.deliveryDeadline.isAfter(challenge.expiresAt)) {
                    throw IllegalArgumentException("delivery deadline exceeds challenge expiry")
                }
                if (challenge.queueDeadline != null && challenge.queueDeadline.isAfter(challenge.expiresAt)) {
                    throw IllegalArgumentException("queue deadline exceeds challenge expiry")
                }
                if (attempts.map { it.attemptId }.size != attempts.map { it.attemptId }.toSet().size) {
                    throw IllegalArgumentException("delivery attempt IDs are duplicated")
                }
                challenge.attempts.forEach { attempt ->
                    if (!attempt.deliveryDeadline.isAfter(attempt.requestedAt) ||
                        attempt.deliveryDeadline.isAfter(challenge.expiresAt)
                    ) throw IllegalArgumentException("delivery attempt deadline is invalid")
                    val expectedCursorKinds = when (challenge.channel) {
                        // SMS may be observed directly or through the
                        // explicitly allowlisted SMS-app notification path.
                        Channel.SMS -> setOf("sms", "notification", "local")
                        Channel.EMAIL -> setOf("imap", "local")
                        Channel.PUSH_OTP -> setOf("notification", "local")
                    }
                    if (attempt.sourceBaseline.kind !in expectedCursorKinds) {
                        throw IllegalArgumentException("delivery attempt baseline channel is invalid")
                    }
                }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun request(
        method: String,
        path: String,
        body: JSONObject? = null,
        enrollmentToken: String? = null,
        requireClientCertificate: Boolean = true,
    ): JSONObject {
        val connection = openConnection(path, requireClientCertificate)
        try {
            connection.requestMethod = method
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("X-Device-Id", configuration.deviceId)
            secureStore.deviceToken()?.let { connection.setRequestProperty("X-Device-Token", it) }
            enrollmentToken?.let { connection.setRequestProperty("X-Enrollment-Token", it) }
            if (body != null) {
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json")
                connection.outputStream.use { it.write(body.toString().toByteArray(StandardCharsets.UTF_8)) }
            }
            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val responseText = stream?.use(::readFully).orEmpty()
            if (status !in 200..299) {
                val error = extractError(responseText)
                throw GatewayException(status, error.first, error.second)
            }
            return if (responseText.isBlank()) JSONObject() else JSONObject(responseText)
        } finally {
            connection.disconnect()
        }
    }

    private fun openConnection(path: String, requireClientCertificate: Boolean): HttpURLConnection {
        val target = URL(configuration.gatewayBaseUrl.trimEnd('/') + path)
        require(
            target.protocol.equals("https", ignoreCase = true) &&
                target.host.isNotBlank() &&
                target.userInfo == null &&
                target.query == null &&
                target.ref == null,
        ) { "gateway must use a clean HTTPS URL" }
        val connection = target.openConnection()
        require(connection is HttpsURLConnection) { "gateway must use HTTPS" }
        return connection.apply {
            connectTimeout = 5_000
            readTimeout = 10_000
            sslSocketFactory = TlsContextFactory.create(
                configuration = configuration,
                secureStore = secureStore,
                identity = identity,
                requireClientCertificate = requireClientCertificate,
            )
        }
    }

    private fun readFully(stream: java.io.InputStream): String = BufferedInputStream(stream).use { input ->
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8 * 1024)
        var total = 0
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            total += count
            if (total > MAX_RESPONSE_BYTES) throw GatewayException(502, "gateway response is too large")
            output.write(buffer, 0, count)
        }
        output.toString(StandardCharsets.UTF_8.name())
    }

    /** Never echo gateway detail: it could contain an OTP or source body. */
    private fun extractError(text: String): Pair<String, String?> = try {
        val root = JSONObject(text)
        val detail = root.optJSONObject("detail")
        val rawCode = detail?.optString("code") ?: root.optString("code")
        val code = rawCode.takeIf { it.matches(Regex("[A-Za-z0-9_.-]{1,64}")) }
        (if (code == null) "gateway request failed" else "gateway request failed ($code)") to code
    } catch (_: Exception) {
        "gateway request failed" to null
    }

    private fun containsMarker(value: String, marker: String, caseSensitive: Boolean): Boolean =
        if (caseSensitive) value.contains(marker) else value.contains(marker, ignoreCase = true)

    private fun encode(value: String): String = java.net.URLEncoder.encode(value, StandardCharsets.UTF_8.name())

    companion object {
        private const val MAX_RESPONSE_BYTES = 1 * 1024 * 1024
        private const val CLOCK_SKEW_TOLERANCE_SECONDS = 60L
        private val VALID_ATTEMPT_STATES = setOf("open", "candidate", "selected", "superseded", "no_delivery", "ambiguous", "expired", "cancelled")
    }
}
