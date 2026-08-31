package com.riftweld.authenticator.model

import android.content.Context
import com.riftweld.authenticator.security.AssignmentVerifier
import com.riftweld.authenticator.security.SecureStore
import com.riftweld.authenticator.source.LocalEventDatabase
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant

/** Durable encrypted local representation of assignments and source bindings. */
class LocalConfigurationStore(context: Context) : AutoCloseable {
    private val secureStore = SecureStore(context.applicationContext)
    private val eventDatabase = LocalEventDatabase(context.applicationContext)

    fun load(): LocalConfiguration {
        val encoded = eventDatabase.state(STORAGE_KEY)
            ?: secureStore.get(STORAGE_KEY)?.also {
                // Migrate the pre-database encrypted preference exactly once.
                // The database is now the sole source of truth for profiles,
                // bindings, and gateway configuration.
                eventDatabase.setState(STORAGE_KEY, it)
                secureStore.delete(STORAGE_KEY)
            }
            ?: return LocalConfiguration()
        return try {
            val root = JSONObject(encoded)
            val deviceId = root.optString("device_id")
            // The copy in the configuration blob is not trusted.  The
            // enrollment response stores the authoritative assignment key in
            // SecureStore, so restart loading can verify every assignment
            // before exposing it to source workers.
            val assignmentSigningKey = secureStore.get("assignment_signing_public_key_base64").orEmpty()
            LocalConfiguration(
                gatewayBaseUrl = root.optString("gateway_base_url"),
                gatewayCaPem = root.optString("gateway_ca_pem"),
                gatewayCaFingerprintSha256 = root.optString("gateway_ca_fingerprint_sha256")
                    .trim().lowercase(),
                deviceId = deviceId,
                // The encrypted configuration is still untrusted input.  The
                // assignment verification key is stored separately and is
                // never recovered from this JSON blob.
                assignmentSigningPublicKeyBase64 = assignmentSigningKey,
                assignments = parseAssignments(
                    root.optJSONArray("assignments"),
                    expectedDeviceId = deviceId,
                    signingKeyBase64 = assignmentSigningKey,
                ),
                mailboxes = parseMailboxes(root.optJSONArray("mailboxes")),
                physicalBindings = parsePhysicalBindings(root.optJSONArray("physical_bindings")),
            )
        } catch (_: Exception) {
            eventDatabase.deleteState(STORAGE_KEY)
            secureStore.delete(STORAGE_KEY)
            LocalConfiguration()
        }
    }

    fun save(configuration: LocalConfiguration) {
        val root = JSONObject()
            .put("gateway_base_url", configuration.gatewayBaseUrl)
            .put("gateway_ca_pem", configuration.gatewayCaPem)
            .put("gateway_ca_fingerprint_sha256", configuration.gatewayCaFingerprintSha256.trim().lowercase())
            .put("device_id", configuration.deviceId)
            // Do not make the configuration blob an authorization source.
            .put("assignment_signing_public_key_base64", "")
            .put("assignments", JSONArray().also { array -> configuration.assignments.forEach { array.put(assignmentJson(it)) } })
            .put("mailboxes", JSONArray().also { array -> configuration.mailboxes.forEach { array.put(mailboxJson(it)) } })
            .put("physical_bindings", JSONArray().also { array -> configuration.physicalBindings.forEach { array.put(physicalBindingJson(it)) } })
        eventDatabase.setState(STORAGE_KEY, root.toString())
        // Remove a stale pre-migration copy if one is still present.
        secureStore.delete(STORAGE_KEY)
    }

    override fun close() {
        eventDatabase.close()
    }

    private fun assignmentJson(assignment: ProfileAssignment): JSONObject {
        val profile = assignment.sourceProfile
        return JSONObject()
            .put("assignment_id", assignment.assignmentId)
            .put("device_id", assignment.deviceId)
            .put("issued_at", assignment.issuedAt.toString())
            .put("expires_at", assignment.expiresAt.toString())
            .put("signature", assignment.signature)
            .put(
                "source_profile",
                JSONObject()
                    .put("source_profile_id", profile.sourceProfileId)
                    .put("workspace_id", profile.workspaceId)
                    .put("identity_id", profile.identityId)
                    .put("label", profile.label)
                    .put("channel", profile.channel.wireValue)
                    .put("physical_binding_id", profile.physicalBindingId)
                    .put("collision_domain_id", profile.collisionDomainId)
                    .put("routing_mode", profile.routingMode.wireValue)
                    .put("revision", profile.revision)
                    .put("enabled", profile.enabled)
                    .put("assigned_device_id", profile.assignedDeviceId)
                    .put("selectors", selectorsJson(profile.selectors))
                    .put("parser", parserJson(profile.parser))
                    .put("timing", timingJson(profile.timing)),
            )
    }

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

    private fun timingJson(value: TimingPolicy): JSONObject = JSONObject()
        .put("quiet_period_seconds", value.quietPeriodSeconds)
        .put("delivery_window_seconds", value.deliveryWindowSeconds)
        .put("queue_timeout_seconds", value.queueTimeoutSeconds)
        .put("max_challenge_lifetime_seconds", value.maxChallengeLifetimeSeconds)
        .put("max_attempts", value.maxAttempts)
        .put("source_retention_seconds", value.sourceRetentionSeconds)

    private fun mailboxJson(value: LocalMailboxConnection): JSONObject = JSONObject()
        .put("connection_id", value.connectionId)
        .put("host", value.host)
        .put("port", value.port)
        .put("username", value.username)
        .put("mailbox", value.mailbox)
        .put("password_secret_name", value.passwordSecretName)
        .put("enabled", value.enabled)

    private fun physicalBindingJson(value: LocalPhysicalBinding): JSONObject = JSONObject()
        .put("physical_binding_id", value.physicalBindingId)
        .put("channel", value.channel.wireValue)
        .put("local_identifier", value.localIdentifier)
        .putOpt("fallback_package_name", value.fallbackPackageName)
        .putOpt("fallback_signing_certificate_sha256", value.fallbackSigningCertificateSha256)
        .putOpt("signing_certificate_sha256", value.signingCertificateSha256)
        .put("enabled", value.enabled)

    private fun parseAssignments(
        values: JSONArray?,
        expectedDeviceId: String,
        signingKeyBase64: String,
    ): List<ProfileAssignment> = buildList {
        if (values == null) return@buildList
        val now = Instant.now()
        for (index in 0 until values.length()) {
            try {
                val value = values.getJSONObject(index)
                val profileValue = value.getJSONObject("source_profile")
                val selectors = profileValue.optJSONObject("selectors") ?: JSONObject()
                val parser = profileValue.optJSONObject("parser") ?: JSONObject()
                val timing = profileValue.optJSONObject("timing") ?: JSONObject()
                val profile = SourceProfile(
                    sourceProfileId = profileValue.getString("source_profile_id"),
                    workspaceId = profileValue.getString("workspace_id"),
                    identityId = profileValue.getString("identity_id"),
                    label = profileValue.getString("label"),
                    channel = Channel.fromWire(profileValue.getString("channel")) ?: continue,
                    physicalBindingId = profileValue.getString("physical_binding_id"),
                    collisionDomainId = profileValue.getString("collision_domain_id"),
                    routingMode = RoutingMode.fromWire(profileValue.getString("routing_mode")) ?: continue,
                    selectors = SourceSelectors(
                        subscriptionId = selectors.optString("subscription_id").takeIf { it.isNotBlank() },
                        lineFingerprint = selectors.optString("line_fingerprint").takeIf { it.isNotBlank() },
                        sender = selectors.optString("sender").takeIf { it.isNotBlank() },
                        recipient = selectors.optString("recipient").takeIf { it.isNotBlank() },
                        deliveredTo = selectors.optString("delivered_to").takeIf { it.isNotBlank() },
                        originalRecipient = selectors.optString("original_recipient").takeIf { it.isNotBlank() },
                        subjectMarker = selectors.optString("subject_marker").takeIf { it.isNotBlank() },
                        bodyMarker = selectors.optString("body_marker").takeIf { it.isNotBlank() },
                        packageName = selectors.optString("package_name").takeIf { it.isNotBlank() },
                        signingCertificateSha256 = selectors.optString("signing_certificate_sha256").takeIf { it.isNotBlank() },
                        providerAttemptId = selectors.optString("provider_attempt_id").takeIf { it.isNotBlank() },
                        partitionMarker = selectors.optString("partition_marker").takeIf { it.isNotBlank() },
                        mailboxConnectionId = selectors.optString("mailbox_connection_id").takeIf { it.isNotBlank() },
                    ),
                    parser = ParserProfile(
                        codeMinLength = parser.optInt("code_min_length", 4),
                        codeMaxLength = parser.optInt("code_max_length", 8),
                        requiredMarker = parser.optString("required_marker").takeIf { it.isNotBlank() },
                        markerCaseSensitive = parser.optBoolean("marker_case_sensitive", false),
                        resendSemantics = parser.optString("resend_semantics", "latest_attempt_wins"),
                    ),
                    timing = TimingPolicy(
                        quietPeriodSeconds = timing.optInt("quiet_period_seconds", 5),
                        deliveryWindowSeconds = timing.optInt("delivery_window_seconds", 120),
                        queueTimeoutSeconds = timing.optInt("queue_timeout_seconds", 300),
                        maxChallengeLifetimeSeconds = timing.optInt("max_challenge_lifetime_seconds", 900),
                        maxAttempts = timing.optInt("max_attempts", 3),
                        sourceRetentionSeconds = timing.optInt("source_retention_seconds", 600),
                    ),
                    revision = profileValue.optInt("revision", 1),
                    enabled = profileValue.optBoolean("enabled", true),
                    assignedDeviceId = profileValue.getString("assigned_device_id"),
                )
                val assignment = ProfileAssignment(
                    assignmentId = value.getString("assignment_id"),
                    deviceId = value.getString("device_id"),
                    issuedAt = Instant.parse(value.getString("issued_at")),
                    expiresAt = Instant.parse(value.getString("expires_at")),
                    signature = value.getString("signature"),
                    sourceProfile = profile,
                )
                if (AssignmentVerifier.verify(assignment, signingKeyBase64, expectedDeviceId, now)) {
                    add(assignment)
                }
            } catch (_: Exception) {
                // A malformed, stale, or unverifiable assignment is ignored
                // and reported as not ready.  Persisted assignments are never
                // trusted merely because they were present before a restart.
            }
        }
    }

    private fun parseMailboxes(values: JSONArray?): List<LocalMailboxConnection> = buildList {
        if (values == null) return@buildList
        for (index in 0 until values.length()) {
            try {
                val value = values.getJSONObject(index)
                add(
                    LocalMailboxConnection(
                        connectionId = value.getString("connection_id"),
                        host = value.getString("host"),
                        port = value.optInt("port", 993),
                        username = value.getString("username"),
                        mailbox = value.optString("mailbox", "INBOX"),
                        passwordSecretName = value.getString("password_secret_name")
                            .takeIf { it == "mailbox_password:${value.getString("connection_id")}" }
                            ?: continue,
                        enabled = value.optBoolean("enabled", true),
                    ),
                )
            } catch (_: Exception) {
                // Ignore malformed local source entries; readiness will expose it.
            }
        }
    }

    private fun parsePhysicalBindings(values: JSONArray?): List<LocalPhysicalBinding> = buildList {
        if (values == null) return@buildList
        for (index in 0 until values.length()) {
            try {
                val value = values.getJSONObject(index)
                add(
                    LocalPhysicalBinding(
                        physicalBindingId = value.getString("physical_binding_id"),
                        channel = Channel.fromWire(value.getString("channel")) ?: continue,
                        localIdentifier = value.getString("local_identifier"),
                        fallbackPackageName = value.optString("fallback_package_name")
                            .takeIf { it.isNotBlank() },
                        fallbackSigningCertificateSha256 = value.optString("fallback_signing_certificate_sha256")
                            .takeIf { it.isNotBlank() },
                        signingCertificateSha256 = value.optString("signing_certificate_sha256")
                            .takeIf { it.isNotBlank() },
                        enabled = value.optBoolean("enabled", true),
                    ),
                )
            } catch (_: Exception) {
                // Ignore malformed local binding entries; readiness reports them.
            }
        }
    }

    companion object {
        private const val STORAGE_KEY = "local_configuration"
    }
}
