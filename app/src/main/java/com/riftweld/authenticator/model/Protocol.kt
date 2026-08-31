package com.riftweld.authenticator.model

import android.content.Context
import java.time.Instant

enum class Channel(val wireValue: String) {
    SMS("sms"),
    EMAIL("email"),
    PUSH_OTP("push_otp");

    companion object {
        fun fromWire(value: String?): Channel? = entries.firstOrNull { it.wireValue == value }
    }
}

enum class RoutingMode(val wireValue: String) {
    EXCLUSIVE("exclusive"),
    PARTITIONED("partitioned");

    companion object {
        fun fromWire(value: String?): RoutingMode? = entries.firstOrNull { it.wireValue == value }
    }
}

enum class CapabilityState(val wireValue: String) {
    REQUESTED("requested"),
    QUEUED("queued"),
    ROUTED("routed"),
    WAITING("waiting"),
    CANDIDATE("candidate"),
    AVAILABLE("available"),
    CLAIMED("claimed"),
    CONSUMED("consumed"),
    REJECTED("rejected"),
    AMBIGUOUS("ambiguous"),
    NO_DELIVERY("no_delivery"),
    EXPIRED("expired"),
    DEVICE_UNAVAILABLE("device_unavailable"),
    DELIVERY_UNKNOWN("delivery_unknown"),
    INVALIDATED("invalidated"),
    CANCELLED("cancelled");

    companion object {
        fun fromWire(value: String?): CapabilityState? =
            entries.firstOrNull { it.wireValue == value }
    }
}

enum class OrderSource(val wireValue: String) {
    PROVIDER_ATTEMPT_ID("provider_attempt_id"),
    PROVIDER_SEQUENCE("provider_sequence"),
    SOURCE_CURSOR("source_cursor"),
    OBSERVED_AT("observed_at"),
    INGESTION_SEQUENCE("ingestion_sequence");

    companion object {
        fun fromWire(value: String?): OrderSource? = entries.firstOrNull {
            it.wireValue == value || it.name == value
        }
    }
}

data class TimingPolicy(
    val quietPeriodSeconds: Int = 5,
    val deliveryWindowSeconds: Int = 120,
    val queueTimeoutSeconds: Int = 300,
    val maxChallengeLifetimeSeconds: Int = 900,
    val maxAttempts: Int = 3,
    val sourceRetentionSeconds: Int = 600,
)

data class ParserProfile(
    val codeMinLength: Int = 4,
    val codeMaxLength: Int = 8,
    val requiredMarker: String? = null,
    val markerCaseSensitive: Boolean = false,
    val resendSemantics: String = "latest_attempt_wins",
)

data class SourceSelectors(
    val subscriptionId: String? = null,
    val lineFingerprint: String? = null,
    val sender: String? = null,
    val recipient: String? = null,
    val deliveredTo: String? = null,
    val originalRecipient: String? = null,
    val subjectMarker: String? = null,
    val bodyMarker: String? = null,
    val packageName: String? = null,
    val signingCertificateSha256: String? = null,
    val providerAttemptId: String? = null,
    val partitionMarker: String? = null,
    val mailboxConnectionId: String? = null,
)

data class SourceProfile(
    val sourceProfileId: String,
    val workspaceId: String,
    val identityId: String,
    val label: String,
    val channel: Channel,
    val physicalBindingId: String,
    val collisionDomainId: String,
    val routingMode: RoutingMode,
    val selectors: SourceSelectors,
    val parser: ParserProfile = ParserProfile(),
    val timing: TimingPolicy = TimingPolicy(),
    val revision: Int = 1,
    val enabled: Boolean = true,
    val assignedDeviceId: String,
)

data class ProfileAssignment(
    val assignmentId: String,
    val deviceId: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val signature: String,
    val sourceProfile: SourceProfile,
)

data class ProfileReadiness(
    val sourceProfileId: String,
    val revision: Int,
    val ready: Boolean,
    val reason: String? = null,
    val lastSourceEventAt: Instant? = null,
)

data class SourceCursor(
    val kind: String,
    val value: String,
    val reliable: Boolean = true,
) {
    fun isWellFormed(): Boolean =
        kind.matches(Regex("[a-z][a-z0-9_-]{0,31}")) &&
            value.isNotBlank() && value.length <= 256
}

data class SourceCursorReport(
    val physicalBindingId: String,
    val channel: Channel,
    val sourceCursor: SourceCursor,
)

data class MatchFacts(
    val physicalBindingMatch: Boolean,
    val sourceProfileMatch: Boolean,
    val subscriptionMatch: Boolean? = null,
    val lineFingerprintMatch: Boolean? = null,
    val senderMatch: Boolean? = null,
    val recipientMatch: Boolean? = null,
    val mailboxConnectionMatch: Boolean? = null,
    val subjectMarkerMatch: Boolean? = null,
    val bodyMarkerMatch: Boolean? = null,
    val partitionMatch: Boolean? = null,
    val packageMatch: Boolean? = null,
    val certificateMatch: Boolean? = null,
    val providerAttemptMatch: Boolean? = null,
    val timestampValid: Boolean,
    val orderSource: OrderSource,
    val orderValue: String,
)

data class DeliveryAttempt(
    val attemptId: String,
    val attemptNumber: Int,
    val state: String,
    val requestedAt: Instant,
    val deliveryDeadline: Instant,
    val sourceBaseline: SourceCursor,
    val sourceBaselines: List<SourceCursor> = emptyList(),
    val supersedesAttemptId: String? = null,
    val candidateCount: Int = 0,
    val selectedSourceEventId: String? = null,
)

data class ActiveChallenge(
    val challengeId: String,
    val workspaceId: String,
    val runId: String,
    val identityId: String,
    val sourceProfileId: String,
    val physicalBindingId: String,
    val collisionDomainId: String,
    val targetService: String,
    val expectedTenantId: String,
    val expectedPrivilege: String,
    val channel: Channel,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val deliveryDeadline: Instant?,
    val queuePosition: Int? = null,
    val queueDeadline: Instant? = null,
    val attempts: List<DeliveryAttempt> = emptyList(),
    val deviceId: String?,
    val state: CapabilityState,
)

/** Raw source material is local-only and is never serialized into gateway events. */
data class SourceCandidate(
    val channel: Channel,
    val sourceEventId: String,
    val body: String,
    val physicalBindingId: String? = null,
    val sourceProfileId: String? = null,
    val attemptId: String? = null,
    val sender: String? = null,
    val lineFingerprint: String? = null,
    val recipient: String? = null,
    val deliveredTo: String? = null,
    val originalRecipient: String? = null,
    /** All recipient/header addresses, retained locally for alias matching. */
    val recipientAddresses: List<String> = emptyList(),
    val mailboxConnectionId: String? = null,
    val subject: String? = null,
    val packageName: String? = null,
    val signingCertificateSha256: String? = null,
    val subscriptionId: String? = null,
    val partitionValue: String? = null,
    val deduplicationUncertain: Boolean = false,
    val providerAttemptId: String? = null,
    /** Provider-native identity (SMS row ID or notification key) when available. */
    val providerMessageId: String? = null,
    val sourceCursor: SourceCursor? = null,
    val orderSource: OrderSource = OrderSource.OBSERVED_AT,
    val orderValue: String = "",
    val representation: String = "provider",
    val receivedAt: Instant = Instant.now(),
    val observedAt: Instant = Instant.now(),
    val sourceExpiresAt: Instant? = null,
)

data class DeviceHeartbeat(
    val deviceId: String,
    val connectivity: String,
    val batteryPercent: Int,
    val charging: Boolean,
    val appVersion: String,
    val grantedPermissions: Map<String, Boolean>,
    val profiles: List<ProfileReadiness>,
    val clockSkewSeconds: Double,
    val idempotencyKey: String,
    val batteryOptimizationExempt: Boolean = false,
    val notificationAccessGranted: Boolean = false,
    val readSmsGranted: Boolean = false,
)

data class LocalMailboxConnection(
    val connectionId: String,
    val host: String,
    val port: Int = 993,
    val username: String,
    val mailbox: String = "INBOX",
    val passwordSecretName: String,
    val enabled: Boolean = true,
)

/** Explicit operator-selected local representation of a gateway binding. */
data class LocalPhysicalBinding(
    val physicalBindingId: String,
    val channel: Channel,
    /** Primary provider identity: subscription ID, mailbox connection ID, or package name. */
    val localIdentifier: String,
    /** Optional second representation for SMS: the notification-producing SMS app. */
    val fallbackPackageName: String? = null,
    val fallbackSigningCertificateSha256: String? = null,
    val signingCertificateSha256: String? = null,
    val enabled: Boolean = true,
)

data class LocalConfiguration(
    val gatewayBaseUrl: String = "",
    val gatewayCaPem: String = "",
    /** Optional explicit SHA-256 pin for the DER-encoded gateway CA. */
    val gatewayCaFingerprintSha256: String = "",
    val deviceId: String = "",
    val assignmentSigningPublicKeyBase64: String = "",
    val assignments: List<ProfileAssignment> = emptyList(),
    val mailboxes: List<LocalMailboxConnection> = emptyList(),
    val physicalBindings: List<LocalPhysicalBinding> = emptyList(),
) {
    val configured: Boolean
        get() = gatewayBaseUrl.startsWith("https://", ignoreCase = true) &&
            gatewayCaPem.isNotBlank() && deviceId.isNotBlank()

    fun profiles(channel: Channel? = null): List<SourceProfile> = assignments
        .asSequence()
        .filter { it.deviceId == deviceId && it.expiresAt.isAfter(Instant.now()) }
        .map { it.sourceProfile }
        .filter { it.enabled && (channel == null || it.channel == channel) }
        .toList()

    fun assignment(profileId: String): ProfileAssignment? = assignments.firstOrNull {
        it.sourceProfile.sourceProfileId == profileId &&
            it.deviceId == deviceId &&
            it.sourceProfile.assignedDeviceId == deviceId &&
            it.sourceProfile.enabled &&
            it.expiresAt.isAfter(Instant.now())
    }

    fun mailbox(connectionId: String): LocalMailboxConnection? =
        mailboxes.firstOrNull { it.connectionId == connectionId && it.enabled }

    fun physicalBinding(bindingId: String): LocalPhysicalBinding? = physicalBindings.firstOrNull {
        it.physicalBindingId == bindingId && it.enabled
    }

    companion object {
        fun load(context: Context): LocalConfiguration {
            val store = LocalConfigurationStore(context)
            return try {
                store.load()
            } finally {
                store.close()
            }
        }

        fun save(context: Context, configuration: LocalConfiguration) {
            val store = LocalConfigurationStore(context)
            try {
                store.save(configuration)
            } finally {
                store.close()
            }
        }
    }
}

data class StatusSnapshot(
    val enrollment: String = "not_configured",
    val gateway: String = "unknown",
    val service: String = "stopped",
    val sms: String = "unknown",
    val imap: String = "unknown",
    val push: String = "unknown",
    val queue: String = "unknown",
    val lastError: String? = null,
    val lastUpdatedEpochMs: Long = System.currentTimeMillis(),
)

class StatusStore(context: Context) {
    private val preferences = context.getSharedPreferences("status", Context.MODE_PRIVATE)

    @Synchronized
    fun read(): StatusSnapshot = StatusSnapshot(
        enrollment = preferences.getString("enrollment", "not_configured") ?: "not_configured",
        gateway = preferences.getString("gateway", "unknown") ?: "unknown",
        service = preferences.getString("service", "stopped") ?: "stopped",
        sms = preferences.getString("sms", "unknown") ?: "unknown",
        imap = preferences.getString("imap", "unknown") ?: "unknown",
        push = preferences.getString("push", "unknown") ?: "unknown",
        queue = preferences.getString("queue", "unknown") ?: "unknown",
        lastError = preferences.getString("last_error", null),
        lastUpdatedEpochMs = preferences.getLong("updated", System.currentTimeMillis()),
    )

    @Synchronized
    fun update(transform: (StatusSnapshot) -> StatusSnapshot) {
        val value = transform(read()).copy(lastUpdatedEpochMs = System.currentTimeMillis())
        preferences.edit()
            .putString("enrollment", value.enrollment)
            .putString("gateway", value.gateway)
            .putString("service", value.service)
            .putString("sms", value.sms)
            .putString("imap", value.imap)
            .putString("push", value.push)
            .putString("queue", value.queue)
            .putString("last_error", value.lastError)
            .putLong("updated", value.lastUpdatedEpochMs)
            .commit()
    }
}
