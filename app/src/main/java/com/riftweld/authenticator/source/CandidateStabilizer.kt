package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.ActiveChallenge
import com.riftweld.authenticator.model.DeliveryAttempt
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceProfile
import java.time.Instant

internal data class CandidateEntry(
    val challenge: ActiveChallenge,
    val attempt: DeliveryAttempt,
    val profile: SourceProfile,
    val source: SourceCandidate,
    val otp: String,
)

/**
 * Holds candidates until the profile quiet period expires, then selects only
 * a strictly ordered newest candidate.  OTP values never leave this process
 * except through the gateway client’s write-only submission call.
 */
class CandidateStabilizer {
    private val groups = linkedMapOf<String, MutableList<CandidateEntry>>()
    private val lastSeen = mutableMapOf<String, Instant>()

    @Synchronized
    fun offer(
        challenge: ActiveChallenge,
        attempt: DeliveryAttempt,
        profile: SourceProfile,
        source: SourceCandidate,
        otp: String,
        now: Instant = Instant.now(),
    ): Boolean {
        val key = key(challenge, attempt)
        val entries = groups.getOrPut(key) { mutableListOf() }
        if (entries.any { it.source.sourceEventId == source.sourceEventId }) return false
        entries += CandidateEntry(challenge, attempt, profile, source, otp)
        lastSeen[key] = now
        return true
    }

    @Synchronized
    fun drain(now: Instant = Instant.now()): List<CandidateResolution> {
        val readyKeys = groups.keys.filter { key ->
            val profile = groups[key]?.firstOrNull()?.profile ?: return@filter false
            val seen = lastSeen[key] ?: return@filter false
            !now.isBefore(seen.plusSeconds(profile.timing.quietPeriodSeconds.toLong()))
        }
        return readyKeys.mapNotNull { key ->
            val entries = groups.remove(key).orEmpty()
            lastSeen.remove(key)
            resolve(entries)
        }
    }

    @Synchronized
    fun requeue(resolution: CandidateResolution, now: Instant = Instant.now()) {
        val entries = resolution.entries
        if (entries.isEmpty()) return
        val key = key(entries.first().challenge, entries.first().attempt)
        groups[key] = entries.toMutableList()
        lastSeen[key] = now
    }

    @Synchronized
    fun clear() {
        groups.clear()
        lastSeen.clear()
    }

    private fun resolve(entries: List<CandidateEntry>): CandidateResolution? {
        val first = entries.firstOrNull() ?: return null
        var newest = first
        for (entry in entries.drop(1)) {
            when (SourceOrdering.compareCandidates(entry.source, newest.source)) {
                OrderingResult.NEWER -> newest = entry
                OrderingResult.OLDER -> Unit
                OrderingResult.TIED, OrderingResult.UNKNOWN -> {
                    return CandidateResolution(
                        challenge = first.challenge,
                        attempt = first.attempt,
                        profile = first.profile,
                        selected = null,
                        reason = "candidate ordering or source identity cannot be proven",
                        entries = entries,
                    )
                }
            }
        }
        return CandidateResolution(
            challenge = newest.challenge,
            attempt = newest.attempt,
            profile = newest.profile,
            selected = newest,
            reason = null,
            entries = entries,
        )
    }

    private fun key(challenge: ActiveChallenge, attempt: DeliveryAttempt): String =
        "${challenge.challengeId}\u0000${attempt.attemptId}"
}

class CandidateResolution internal constructor(
    val challenge: ActiveChallenge,
    val attempt: DeliveryAttempt,
    val profile: SourceProfile,
    internal val selected: CandidateEntry?,
    val reason: String?,
    internal val entries: List<CandidateEntry>,
) {
    override fun toString(): String =
        "CandidateResolution(challengeId=${challenge.challengeId}, attemptId=${attempt.attemptId}, " +
            "sourceEventId=${selected?.source?.sourceEventId}, ambiguous=${reason != null})"
}
