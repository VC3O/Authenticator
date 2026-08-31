package com.riftweld.authenticator.source

import android.Manifest
import android.app.Notification
import android.content.pm.PackageManager
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.telephony.SubscriptionManager
import androidx.core.content.ContextCompat
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.LocalConfiguration
import com.riftweld.authenticator.model.LocalPhysicalBinding
import com.riftweld.authenticator.model.OrderSource
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceCursor
import com.riftweld.authenticator.security.SecureStore
import com.riftweld.authenticator.service.CapabilityForegroundService
import java.security.MessageDigest
import java.time.Instant

/**
 * Reads only assigned notification packages.  Notification access is not a
 * general approval automation channel: only numeric OTP notifications from
 * an allowlisted package and signing certificate are considered.
 */
class AuthenticatorNotificationListenerService : NotificationListenerService() {
    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val body = notificationText(sbn.notification) ?: return
        val configuration = LocalConfiguration.load(this)
        val packageCertificate = signingCertificateSha256(sbn.packageName) ?: return
        val secureStore = SecureStore(this)
        val eventDatabase = LocalEventDatabase(this)
        val observation = try {
            nextObservation(eventDatabase, secureStore)
        } finally {
            eventDatabase.close()
        }
        val profiles = configuration.profiles()
            .filter { profile ->
                val binding = configuration.physicalBinding(profile.physicalBindingId) ?: return@filter false
                when (profile.channel) {
                    Channel.SMS -> profile.selectors.packageName == sbn.packageName &&
                        profile.selectors.signingCertificateSha256.equals(packageCertificate, ignoreCase = true) &&
                        smsFallbackBindingAvailable(binding, sbn.packageName, packageCertificate)
                    Channel.PUSH_OTP -> profile.selectors.packageName == sbn.packageName &&
                        profile.selectors.signingCertificateSha256.equals(packageCertificate, ignoreCase = true) &&
                        binding.channel == Channel.PUSH_OTP &&
                        binding.localIdentifier == sbn.packageName &&
                        (binding.signingCertificateSha256 == null ||
                            binding.signingCertificateSha256.equals(packageCertificate, ignoreCase = true))
                    Channel.EMAIL -> false
                }
            }
        if (profiles.isEmpty()) return
        // A single notification may be assigned to several programs.  Keep
        // one source identity per channel, leave the profile unset, and let
        // the gateway evaluate every authorized profile.  This prevents the
        // first profile in configuration order from stealing a shared event.
        // The notification key is the provider identity.  Keeping the body
        // out of the ID means an in-place notification update is detected as
        // an event-ID/content collision instead of becoming a second silently
        // competing event.
        val eventHash = secureStore.fingerprint("notification|${sbn.key}")
        profiles.groupBy { it.channel }.forEach { (channel, channelProfiles) ->
            val physicalBindingId = channelProfiles
                .map { it.physicalBindingId }
                .distinct()
                .singleOrNull()
            // A notification does not carry SIM identity. If it could belong
            // to more than one physical binding, do not guess a route.
            if (physicalBindingId == null) return@forEach
            val source = SourceCandidate(
                channel = channel,
                sourceEventId = "notification-$eventHash".take(220),
                body = body,
                physicalBindingId = physicalBindingId,
                sender = notificationTitle(sbn.notification),
                subject = notificationTitle(sbn.notification),
                packageName = sbn.packageName,
                signingCertificateSha256 = packageCertificate,
                providerMessageId = sbn.key,
                sourceCursor = SourceCursor("notification", observation.toString(), reliable = true),
                orderSource = OrderSource.SOURCE_CURSOR,
                orderValue = observation.toString(),
                representation = "notification",
                receivedAt = Instant.ofEpochMilli(sbn.postTime),
                observedAt = Instant.now(),
            )
            runCatching {
                val queue = PendingSourceQueue(this, secureStore)
                try {
                    queue.enqueue(source)
                } finally {
                    queue.close()
                }
            }
            val serviceIntent = android.content.Intent(this, CapabilityForegroundService::class.java)
                .setAction(CapabilityForegroundService.ACTION_SOURCE)
                .putExtra(CapabilityForegroundService.EXTRA_SOURCE_EVENT_ID, source.sourceEventId)
            runCatching { androidx.core.content.ContextCompat.startForegroundService(this, serviceIntent) }
        }
    }

    private fun smsFallbackBindingAvailable(
        binding: LocalPhysicalBinding,
        notificationPackage: String,
        packageCertificate: String,
    ): Boolean {
        if (binding.channel != Channel.SMS ||
            binding.fallbackPackageName != notificationPackage ||
            !binding.fallbackSigningCertificateSha256.equals(packageCertificate, ignoreCase = true)
        ) return false
        if (!packageManager.hasSystemFeature("android.hardware.telephony")) return false
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.READ_PHONE_STATE) !=
            PackageManager.PERMISSION_GRANTED
        ) return false
        return runCatching {
            val subscriptions = getSystemService(SubscriptionManager::class.java)
                ?.activeSubscriptionInfoList
                .orEmpty()
            // Without SIM identity, fallback is safe only when exactly one
            // active subscription is the binding's primary identity.
            subscriptions.size == 1 && subscriptions.single().subscriptionId.toString() == binding.localIdentifier
        }.getOrDefault(false)
    }

    private fun notificationText(notification: Notification): String? = buildList {
        // Keep the title as source metadata (used as a possible sender), but
        // do not mix it into message content. This makes an SMS-app fallback
        // comparable with the direct SMS body for the 60-second dedup window.
        notification.extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.let(::add)
        notification.extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.let(::add)
        notification.extras?.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach { add(it.toString()) }
    }.filter { it.isNotBlank() }.joinToString(" ").takeIf { it.isNotBlank() && it.length <= MAX_BODY_CHARS }

    private fun notificationTitle(notification: Notification): String? =
        notification.extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.takeIf { it.isNotBlank() }

    private fun signingCertificateSha256(packageName: String): String? = try {
        val info = if (android.os.Build.VERSION.SDK_INT >= 28) {
            packageManager.getPackageInfo(packageName, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, android.content.pm.PackageManager.GET_SIGNATURES)
        }
        val signatures = if (android.os.Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners?.toList().orEmpty()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.toList().orEmpty()
        }
        signatures.firstOrNull()?.let { signature ->
            MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                .joinToString("") { byte -> "%02x".format(byte) }
        }
    } catch (_: Exception) {
        null
    }

    private fun nextObservation(database: LocalEventDatabase, secureStore: SecureStore): Long {
        if (database.state(OBSERVATION_KEY) == null) {
            secureStore.get(OBSERVATION_KEY)?.let { legacy ->
                database.setState(OBSERVATION_KEY, legacy)
                secureStore.delete(OBSERVATION_KEY)
            }
        }
        return database.nextCounter(OBSERVATION_KEY)
    }

    companion object {
        private const val MAX_BODY_CHARS = 16 * 1024
        private const val OBSERVATION_KEY = "notification_observation_sequence"
    }
}
