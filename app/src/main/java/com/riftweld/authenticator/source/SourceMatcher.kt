package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.RoutingMode
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceProfile

/** Shared fail-closed selector and partition evaluation for all source types. */
object SourceMatcher {
    fun matches(source: SourceCandidate, profile: SourceProfile): Boolean {
        if (source.channel != profile.channel) return false
        if (source.physicalBindingId != profile.physicalBindingId) return false
        if (source.sourceProfileId != null && source.sourceProfileId != profile.sourceProfileId) return false
        val selectors = profile.selectors

        val isNotification = source.representation == "notification"
        val providerCompatible = source.representation in setOf("provider", "local")
        when (profile.channel) {
            Channel.SMS -> when {
                source.representation == "sms_direct" || providerCompatible -> {
                    if (selectors.subscriptionId != null && source.subscriptionId != selectors.subscriptionId) return false
                    if (selectors.lineFingerprint != null && source.lineFingerprint != selectors.lineFingerprint) return false
                }
                isNotification -> {
                    // SMS-app fallback is a separate representation. The
                    // fallback package/certificate selectors are required;
                    // direct-SMS SIM selectors are not evidence on a
                    // notification and are therefore intentionally ignored.
                    if (selectors.packageName == null || selectors.signingCertificateSha256 == null) return false
                    if (source.packageName != selectors.packageName) return false
                    if (!source.signingCertificateSha256.equals(
                            selectors.signingCertificateSha256,
                            ignoreCase = true,
                        )
                    ) return false
                }
                else -> return false
            }
            Channel.EMAIL -> if (source.representation !in setOf("imap", "provider", "local")) return false
            Channel.PUSH_OTP -> {
                if ((!isNotification && !providerCompatible) ||
                    selectors.packageName == null ||
                    selectors.signingCertificateSha256 == null
                ) {
                    return false
                }
                if (source.packageName != selectors.packageName) return false
                if (!source.signingCertificateSha256.equals(
                        selectors.signingCertificateSha256,
                        ignoreCase = true,
                    )
                ) return false
            }
        }

        if (selectors.sender != null && !source.sender.equals(selectors.sender, ignoreCase = true)) return false
        if (!matchesAddress(selectors.recipient, source.recipient, source.recipientAddresses)) return false
        if (!matchesAddress(selectors.deliveredTo, source.deliveredTo, source.recipientAddresses)) return false
        if (!matchesAddress(selectors.originalRecipient, source.originalRecipient, source.recipientAddresses)) return false
        if (selectors.mailboxConnectionId != null && source.mailboxConnectionId != selectors.mailboxConnectionId) return false
        if (selectors.providerAttemptId != null && source.providerAttemptId != selectors.providerAttemptId) return false
        if (selectors.subjectMarker != null && !contains(
                source.subject.orEmpty(), selectors.subjectMarker, profile.parser.markerCaseSensitive,
            )
        ) return false
        if (selectors.bodyMarker != null && !contains(source.body, selectors.bodyMarker, profile.parser.markerCaseSensitive)) {
            return false
        }

        return profile.routingMode != RoutingMode.PARTITIONED || partitionEvidence(source, profile) != null
    }

    /** Returns evidence from the received source, never from configuration alone. */
    fun partitionEvidence(source: SourceCandidate, profile: SourceProfile): String? {
        if (profile.routingMode != RoutingMode.PARTITIONED) return "exclusive"
        val selectors = profile.selectors
        selectors.partitionMarker?.takeIf {
            contains(source.body, it, profile.parser.markerCaseSensitive)
        }?.let { return it }
        selectors.bodyMarker?.takeIf {
            contains(source.body, it, profile.parser.markerCaseSensitive)
        }?.let { return it }
        selectors.subjectMarker?.takeIf {
            contains(source.subject.orEmpty(), it, profile.parser.markerCaseSensitive)
        }?.let { return it }
        selectors.subscriptionId?.takeIf { source.subscriptionId == it }?.let { return it }
        selectors.lineFingerprint?.takeIf { source.lineFingerprint == it }?.let { return it }
        selectors.recipient?.takeIf { matchesAddress(it, source.recipient, source.recipientAddresses) }?.let { return it }
        selectors.deliveredTo?.takeIf { matchesAddress(it, source.deliveredTo, source.recipientAddresses) }?.let { return it }
        selectors.originalRecipient?.takeIf {
            matchesAddress(it, source.originalRecipient, source.recipientAddresses)
        }?.let { return it }
        selectors.providerAttemptId?.takeIf { source.providerAttemptId == it }?.let { return it }
        return null
    }

    private fun matchesAddress(expected: String?, primary: String?, all: List<String>): Boolean {
        if (expected == null) return true
        return primary?.equals(expected, ignoreCase = true) == true ||
            all.any { it.equals(expected, ignoreCase = true) }
    }

    private fun contains(value: String, marker: String, caseSensitive: Boolean): Boolean =
        if (caseSensitive) value.contains(marker) else value.contains(marker, ignoreCase = true)
}
