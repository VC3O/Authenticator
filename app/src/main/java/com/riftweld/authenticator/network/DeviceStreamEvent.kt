package com.riftweld.authenticator.network

import org.json.JSONArray
import org.json.JSONObject

/** Metadata-only device-stream envelope; OTP/source content is rejected. */
data class DeviceStreamEvent(
    val eventId: String?,
    val cursor: Long?,
    val eventType: String,
    val deviceId: String,
    val workspaceId: String?,
    val runId: String?,
    val challengeId: String?,
    val sourceProfileId: String?,
    val capabilityId: String?,
    val resyncRequired: Boolean,
) {
    companion object {
        private const val MAX_EVENT_BYTES = 64 * 1024
        private val EVENT_TYPES = setOf(
            "device.connected",
            "device.hello.accepted",
            "device.heartbeat.accepted",
            "device.error",
            "device.hello.ack",
            "device.heartbeat.ack",
            "device.assignment.updated",
            "challenge.queued",
            "challenge.routed",
            "challenge.created",
            "challenge.updated",
            "challenge.available",
            "capability.ready",
            "capability.updated",
            "resync.required",
            "error",
        )
        private val FORBIDDEN_KEYS = setOf(
            "otp",
            "raw_body",
            "source_body",
            "body",
            "password",
            "credential",
            "credentials",
            "enrollment_token",
            "private_key",
            "secret",
        )

        fun parse(text: String, expectedDeviceId: String): DeviceStreamEvent? {
            if (text.toByteArray(Charsets.UTF_8).size > MAX_EVENT_BYTES || expectedDeviceId.isBlank()) return null
            return runCatching {
                val root = JSONObject(text)
                if (containsForbiddenKey(root)) return null
                val version = root.opt("event_version")?.toString()?.toIntOrNull() ?: return null
                if (version != 2) return null
                val eventType = root.optString("event_type").takeIf { it in EVENT_TYPES } ?: return null
                val deviceId = bounded(root.optString("device_id")) ?: return null
                if (deviceId != expectedDeviceId) return null
                val eventId = optionalBounded(root, "event_id")
                val cursorValue = when {
                    root.has("event_cursor") -> root.opt("event_cursor")
                    root.has("cursor") -> root.opt("cursor")
                    else -> null
                }
                val cursor = cursorValue?.let { value ->
                    value.toString().toLongOrNull()?.takeIf { it >= 0L }
                        ?: return null
                }
                val workspaceId = optionalBounded(root, "workspace_id")
                val runId = optionalBounded(root, "run_id")
                val challengeId = optionalBounded(root, "challenge_id")
                val sourceProfileId = optionalBounded(root, "source_profile_id")
                val capabilityId = optionalBounded(root, "capability_id")
                if (eventType in setOf("challenge.created", "challenge.updated", "challenge.available") &&
                    (workspaceId == null || runId == null || challengeId == null || sourceProfileId == null)
                ) return null
                DeviceStreamEvent(
                    eventId = eventId,
                    cursor = cursor,
                    eventType = eventType,
                    deviceId = deviceId,
                    workspaceId = workspaceId,
                    runId = runId,
                    challengeId = challengeId,
                    sourceProfileId = sourceProfileId,
                    capabilityId = capabilityId,
                    resyncRequired = root.optBoolean("resync_required", eventType == "resync.required"),
                )
            }.getOrNull()
        }

        private fun optionalBounded(root: JSONObject, key: String): String? =
            if (!root.has(key) || root.isNull(key)) null else bounded(root.optString(key))

        private fun bounded(value: String): String? = value.takeIf {
            it.isNotBlank() && it.length <= 256 && it.none { character ->
                character == '\r' || character == '\n' || character == '\u0000'
            }
        }

        private fun containsForbiddenKey(value: Any): Boolean = when (value) {
            is JSONObject -> value.keys().asSequence().any { key ->
                key.lowercase() in FORBIDDEN_KEYS ||
                    runCatching { containsForbiddenKey(value.get(key)) }.getOrDefault(true)
            }
            is JSONArray -> (0 until value.length()).any { index ->
                runCatching { containsForbiddenKey(value.get(index)) }.getOrDefault(true)
            }
            else -> false
        }
    }
}
