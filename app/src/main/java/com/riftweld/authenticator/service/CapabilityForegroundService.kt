package com.riftweld.authenticator.service

import android.Manifest
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.telephony.SubscriptionManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.riftweld.authenticator.BuildConfig
import com.riftweld.authenticator.R
import com.riftweld.authenticator.model.ActiveChallenge
import com.riftweld.authenticator.model.CapabilityState
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.DeviceHeartbeat
import com.riftweld.authenticator.model.DeliveryAttempt
import com.riftweld.authenticator.model.LocalConfiguration
import com.riftweld.authenticator.model.OrderSource
import com.riftweld.authenticator.model.ProfileReadiness
import com.riftweld.authenticator.model.RoutingMode
import com.riftweld.authenticator.model.SourceCandidate
import com.riftweld.authenticator.model.SourceCursorReport
import com.riftweld.authenticator.model.SourceProfile
import com.riftweld.authenticator.model.StatusStore
import com.riftweld.authenticator.network.CapabilityGatewayClient
import com.riftweld.authenticator.network.DeviceStreamEvent
import com.riftweld.authenticator.network.DeviceWebSocket
import com.riftweld.authenticator.network.GatewayException
import com.riftweld.authenticator.network.TlsContextFactory
import com.riftweld.authenticator.security.DeviceIdentity
import com.riftweld.authenticator.security.SecureStore
import com.riftweld.authenticator.source.BaselineResult
import com.riftweld.authenticator.source.CandidateResolution
import com.riftweld.authenticator.source.CandidateStabilizer
import com.riftweld.authenticator.source.DeduplicationDecision
import com.riftweld.authenticator.source.ImapMailboxSource
import com.riftweld.authenticator.source.LocalEventDatabase
import com.riftweld.authenticator.source.OtpParser
import com.riftweld.authenticator.source.ParseStatus
import com.riftweld.authenticator.source.PendingSourceQueue
import com.riftweld.authenticator.source.RecoveryAlarmReceiver
import com.riftweld.authenticator.source.SmsSourceReader
import com.riftweld.authenticator.source.SourceMatcher
import com.riftweld.authenticator.source.SourceOrdering
import com.riftweld.authenticator.ui.MainActivity
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder
import java.time.Instant
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Long-lived local source relay; all authorization and collision decisions remain gateway-authoritative. */
class CapabilityForegroundService : Service() {
    @Volatile private lateinit var configuration: LocalConfiguration
    @Volatile private lateinit var gateway: CapabilityGatewayClient
    private lateinit var secureStore: SecureStore
    private lateinit var deviceIdentity: DeviceIdentity
    private lateinit var statusStore: StatusStore
    private lateinit var pendingSourceQueue: PendingSourceQueue
    private lateinit var eventDatabase: LocalEventDatabase
    private lateinit var executor: ScheduledThreadPoolExecutor
    private lateinit var powerManager: PowerManager
    private lateinit var connectivityManager: ConnectivityManager
    private var partialWakeLock: PowerManager.WakeLock? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var deviceWebSocket: DeviceWebSocket? = null
    private val emailCycleRunning = AtomicBoolean(false)
    private val candidateCycleRunning = AtomicBoolean(false)
    private val sessionRetryScheduled = AtomicBoolean(false)
    @Volatile private var stopping = false
    @Volatile private var reloading = false
    @Volatile private var sessionGeneration = 0L
    @Volatile private var reconnectDelaySeconds = 5L
    private val candidateStabilizer = CandidateStabilizer()

    override fun onCreate() {
        super.onCreate()
        secureStore = SecureStore(this)
        deviceIdentity = DeviceIdentity()
        statusStore = StatusStore(this)
        pendingSourceQueue = PendingSourceQueue(this, secureStore)
        eventDatabase = LocalEventDatabase(this)
        configuration = LocalConfiguration.load(this)
        gateway = CapabilityGatewayClient(configuration, secureStore, deviceIdentity)
        powerManager = getSystemService(PowerManager::class.java)
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        partialWakeLock = runCatching {
            powerManager.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "RiftweldAuthenticator:source-handoff",
            ).apply { setReferenceCounted(false) }
        }.getOrNull()
        executor = ScheduledThreadPoolExecutor(6)
        createNotificationChannel()
        startForegroundCompat()
        registerNetworkRecovery()
        statusStore.update { it.copy(service = "running") }
        executor.execute { establishSession() }
        executor.scheduleWithFixedDelay({ safeHeartbeat() }, 5, 30, TimeUnit.SECONDS)
        executor.scheduleWithFixedDelay({ safeEmailCycle() }, 8, 15, TimeUnit.SECONDS)
        executor.scheduleWithFixedDelay({ safeSmsRecovery() }, 10, 15, TimeUnit.SECONDS)
        executor.scheduleWithFixedDelay({ safeQueuedSourceCycle() }, 3, 2, TimeUnit.SECONDS)
        executor.scheduleWithFixedDelay({ safeCandidateCycle() }, 1, 1, TimeUnit.SECONDS)
        scheduleRecoveryAlarm(60L)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_RELOAD_CONFIGURATION -> executor.execute { reloadConfiguration() }
            ACTION_RECOVERY -> executor.execute {
                establishSession()
                safeQueuedSourceCycle()
                safeCandidateCycle()
            }
            ACTION_SOURCE -> {
                val sourceEventId = intent.getStringExtra(EXTRA_SOURCE_EVENT_ID) ?: return START_STICKY
                executor.execute {
                    pendingSourceQueue.find(sourceEventId)?.let(::processQueuedSource)
                }
            }
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        scheduleRecoveryAlarm(15L)
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        stopping = true
        statusStore.update { it.copy(service = "stopped") }
        deviceWebSocket?.close()
        networkCallback?.let { callback -> runCatching { connectivityManager.unregisterNetworkCallback(callback) } }
        cancelRecoveryAlarm()
        partialWakeLock?.let { wakeLock -> if (wakeLock.isHeld) runCatching { wakeLock.release() } }
        candidateStabilizer.clear()
        if (::executor.isInitialized) executor.shutdownNow()
        if (::eventDatabase.isInitialized) eventDatabase.close()
        if (::pendingSourceQueue.isInitialized) pendingSourceQueue.close()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    @androidx.annotation.RequiresApi(35)
    override fun onTimeout(startId: Int) {
        statusStore.update {
            it.copy(service = "unavailable", lastError = "foreground-service limit reached; restart required")
        }
        scheduleRecoveryAlarm(60L)
        stopSelf(startId)
    }

    private fun establishSession() {
        if (stopping || reloading) return
        if (!configuration.configured) {
            statusStore.update {
                it.copy(enrollment = "setup_required", gateway = "unconfigured", lastError = "complete local HTTPS gateway setup")
            }
            return
        }
        if (!gateway.hasDeviceToken()) {
            statusStore.update {
                it.copy(enrollment = "enrollment_required", gateway = "configured", lastError = "enter a one-use enrollment token")
            }
            return
        }
        try {
            gateway.ensureEnrolled()
            refreshAssignments()
            sessionRetryScheduled.set(false)
            reconnectDelaySeconds = 5L
            statusStore.update { it.copy(enrollment = "active", gateway = "connected", lastError = null) }
            openDeviceStream()
        } catch (error: Exception) {
            handleGatewayFailure(error)
            scheduleSessionRetry()
        }
    }

    private fun refreshAssignments() {
        try {
            val incoming = gateway.profileAssignments().filter { assignment ->
                assignment.deviceId == configuration.deviceId &&
                    assignment.sourceProfile.assignedDeviceId == configuration.deviceId &&
                    assignment.expiresAt.isAfter(Instant.now())
            }
            // A successful response, including an empty set, revokes anything
            // not currently authorized by the gateway.
            configuration = configuration.copy(assignments = incoming)
            LocalConfiguration.save(this, configuration)
        } catch (error: GatewayException) {
            if (error.statusCode == 502) {
                configuration = configuration.copy(assignments = emptyList())
                LocalConfiguration.save(this, configuration)
            }
            throw error
        }
    }

    private fun scheduleSessionRetry() {
        if (stopping || reloading || !sessionRetryScheduled.compareAndSet(false, true)) return
        val delay = reconnectDelaySeconds
        reconnectDelaySeconds = (delay * 2).coerceAtMost(300L)
        scheduleRecoveryAlarm(delay)
        runCatching {
            executor.schedule(
                {
                    sessionRetryScheduled.set(false)
                    establishSession()
                },
                delay,
                TimeUnit.SECONDS,
            )
        }.onFailure { sessionRetryScheduled.set(false) }
    }

    private fun reloadConfiguration() {
        if (stopping || reloading) return
        reloading = true
        try {
            sessionGeneration += 1
            deviceWebSocket?.close()
            deviceWebSocket = null
            candidateStabilizer.clear()
            val next = LocalConfiguration.load(this)
            val enrollmentIdentityChanged = next.deviceId != configuration.deviceId ||
                next.gatewayBaseUrl != configuration.gatewayBaseUrl ||
                next.gatewayCaPem != configuration.gatewayCaPem ||
                next.gatewayCaFingerprintSha256 != configuration.gatewayCaFingerprintSha256
            if (enrollmentIdentityChanged) {
                clearReenrollmentState()
                configuration = next.copy(
                    assignments = emptyList(),
                    mailboxes = emptyList(),
                    physicalBindings = emptyList(),
                    assignmentSigningPublicKeyBase64 = "",
                )
            } else {
                configuration = next
            }
            LocalConfiguration.save(this, configuration)
            gateway = CapabilityGatewayClient(configuration, secureStore, deviceIdentity)
            statusStore.update {
                it.copy(
                    enrollment = if (configuration.configured) "pending" else "setup_required",
                    gateway = if (configuration.configured) "reconnecting" else "unconfigured",
                    lastError = null,
                )
            }
        } catch (error: Exception) {
            statusStore.update { it.copy(enrollment = "error", gateway = "unavailable", lastError = safeMessage(error)) }
        } finally {
            reloading = false
        }
        if (!stopping) establishSession()
    }

    private fun openDeviceStream() {
        if (stopping || reloading || deviceWebSocket != null || !configuration.configured || !gateway.hasDeviceToken()) return
        val wsBase = configuration.gatewayBaseUrl
            .replaceFirst(Regex("^https://", RegexOption.IGNORE_CASE), "wss://")
            .trimEnd('/')
        val endpoint = "$wsBase/v2/device/stream?device_id=${URLEncoder.encode(configuration.deviceId, "UTF-8")}"
        val generation = sessionGeneration
        try {
            val stream = DeviceWebSocket(
                endpoint = endpoint,
                headers = mapOf(
                    "X-Device-Id" to configuration.deviceId,
                    "X-Device-Token" to (secureStore.deviceToken() ?: ""),
                ),
                sslSocketFactory = TlsContextFactory.create(
                    configuration = configuration,
                    secureStore = secureStore,
                    identity = deviceIdentity,
                    requireClientCertificate = true,
                ),
                onOpen = { opened ->
                    if (generation != sessionGeneration || deviceWebSocket !== opened) {
                        opened.close()
                    } else {
                        runCatching {
                            opened.sendText(
                                JSONObject()
                                    .put("event_version", 2)
                                    .put("event_type", "device.hello")
                                    .put("device_id", configuration.deviceId)
                                    .toString(),
                            )
                        }
                    }
                },
                onText = { text ->
                    if (generation == sessionGeneration) {
                        val event = DeviceStreamEvent.parse(text, configuration.deviceId)
                        if (event == null) {
                            statusStore.update { it.copy(lastError = "invalid metadata-only gateway event") }
                        } else {
                            event.cursor?.let { cursor ->
                                val prior = persistedGatewayCursor()
                                if (cursor > prior) {
                                    eventDatabase.setState(GATEWAY_EVENT_CURSOR_KEY, cursor.toString())
                                }
                            }
                            executor.execute { refreshPending() }
                        }
                    }
                },
                onClosed = {
                    if (generation == sessionGeneration) {
                        deviceWebSocket = null
                        if (!stopping && !reloading) {
                            scheduleSessionRetry()
                        }
                    }
                },
            )
            deviceWebSocket = stream
            stream.start()
        } catch (error: Exception) {
            deviceWebSocket = null
            statusStore.update { it.copy(gateway = "unavailable", lastError = safeMessage(error)) }
            scheduleSessionRetry()
        }
    }

    private fun refreshPending() {
        runCatching {
            gateway.pendingChallenges()
            statusStore.update { it.copy(gateway = "connected", lastError = null) }
        }.onFailure { error -> handleGatewayFailure(error) }
    }

    private fun processQueuedSource(source: SourceCandidate) {
        when (safelyProcessSource(source)) {
            SourceProcessResult.COMPLETE -> {
                eventDatabase.markProcessed(source.sourceEventId, source.physicalBindingId)
                pendingSourceQueue.remove(source)
            }
            SourceProcessResult.RETRY -> pendingSourceQueue.recordFailure(source)
            SourceProcessResult.KEEP -> Unit
        }
    }

    private fun safelyProcessSource(source: SourceCandidate): SourceProcessResult {
        if (!configuration.configured || !gateway.hasDeviceToken()) return SourceProcessResult.KEEP
        // Advance the gateway high-water mark before attempting to route the
        // event.  This makes an OTP observed while no challenge is active
        // stale for every future challenge, while keeping direct SMS and
        // notification cursors independently orderable.
        val bindingId = source.physicalBindingId
        val cursor = source.sourceCursor
        if (bindingId == null) return SourceProcessResult.COMPLETE
        if (cursor != null) {
            try {
                gateway.reportSourceCursor(
                    SourceCursorReport(
                        physicalBindingId = bindingId,
                        channel = source.channel,
                        sourceCursor = cursor,
                    ),
                )
            } catch (error: Exception) {
                if (isRetryable(error)) {
                    handleGatewayFailure(error, updateEnrollment = false)
                    return SourceProcessResult.RETRY
                }
                // A stale/unorderable or unauthorized source observation can
                // never become a safe candidate by retrying it.
                return SourceProcessResult.COMPLETE
            }
        }
        val deduplication = runCatching { eventDatabase.record(source) }.getOrElse {
            statusStore.update { it.copy(lastError = "local source ledger unavailable") }
            return SourceProcessResult.RETRY
        }
        if (deduplication == DeduplicationDecision.DUPLICATE) return SourceProcessResult.COMPLETE
        val routedSource = source.copy(
            deduplicationUncertain = source.deduplicationUncertain ||
                deduplication == DeduplicationDecision.UNCERTAIN,
        )
        val challenges = try {
            gateway.pendingChallenges().filter { it.channel == source.channel }
        } catch (error: Exception) {
            handleGatewayFailure(error)
            return SourceProcessResult.RETRY
        }
        val matches = challenges.mapNotNull { challenge ->
            val profile = configuration.assignment(challenge.sourceProfileId)?.sourceProfile ?: return@mapNotNull null
            if (challenge.state !in setOf(CapabilityState.ROUTED, CapabilityState.WAITING, CapabilityState.CANDIDATE)) {
                return@mapNotNull null
            }
            val ready = profileReady(profile)
            if (!ready.first) return@mapNotNull null
            if (!SourceMatcher.matches(routedSource, profile)) return@mapNotNull null
            val attempt = challenge.attempts.lastOrNull {
                it.state == "open" || it.state == "candidate"
            } ?: return@mapNotNull null
            when (SourceOrdering.baseline(routedSource, attempt)) {
                BaselineResult.FRESH -> SourceMatch(challenge, attempt, profile)
                BaselineResult.STALE -> null
                BaselineResult.UNPROVABLE -> SourceMatch(challenge, attempt, profile, baselineUnprovable = true)
            }
        }
        if (matches.isEmpty()) {
            // Keep a potentially useful source for the bounded provider/service
            // race. It will expire from the encrypted queue without being
            // trusted by a future attempt because of its source baseline.
            return SourceProcessResult.KEEP
        }
        if (matches.size > 1) {
            var complete = true
            matches.forEach { match ->
                if (!reportAmbiguous(match.challenge, match.attempt.attemptId, "source event matches multiple active challenges")) {
                    complete = false
                }
            }
            return if (complete) SourceProcessResult.COMPLETE else SourceProcessResult.RETRY
        }
        val match = matches.single()
        if (match.baselineUnprovable || routedSource.deduplicationUncertain) {
            return if (reportAmbiguous(
                    match.challenge,
                    match.attempt.attemptId,
                    if (match.baselineUnprovable) "source ordering cannot be proven" else "source representation is ambiguous",
                )
            ) SourceProcessResult.COMPLETE else SourceProcessResult.RETRY
        }
        val parsed = OtpParser.parse(routedSource.body, match.profile.parser)
        return when (parsed.status) {
            ParseStatus.NO_CODE -> SourceProcessResult.COMPLETE
            ParseStatus.AMBIGUOUS -> if (reportAmbiguous(
                    match.challenge,
                    match.attempt.attemptId,
                    parsed.reason ?: "multiple OTP candidates",
                )
            ) SourceProcessResult.COMPLETE else SourceProcessResult.RETRY
            ParseStatus.MATCHED -> {
                val partition = SourceMatcher.partitionEvidence(routedSource, match.profile)
                val candidate = routedSource.copy(partitionValue = partition)
                candidateStabilizer.offer(
                    challenge = match.challenge,
                    attempt = match.attempt,
                    profile = match.profile,
                    source = candidate,
                    otp = parsed.code ?: return SourceProcessResult.COMPLETE,
                )
                updateChannelStatus(source.channel, "candidate")
                SourceProcessResult.KEEP
            }
        }
    }

    private fun safeQueuedSourceCycle() {
        if (stopping || reloading) return
        withWakeLock {
            runCatching {
                pendingSourceQueue.pending().forEach(::processQueuedSource)
                val overflow = pendingSourceQueue.overflowCount()
                statusStore.update {
                    it.copy(queue = if (overflow > 0L) "overflow" else "ready")
                }
            }.onFailure { statusStore.update { it.copy(lastError = "local source queue unavailable", queue = "unavailable") } }
        }
    }

    private fun safeCandidateCycle() {
        if (stopping || reloading || !candidateCycleRunning.compareAndSet(false, true)) return
        try {
            withWakeLock {
                val resolutions = candidateStabilizer.drain()
                if (resolutions.isEmpty()) return@withWakeLock
                val currentChallenges = runCatching { gateway.pendingChallenges().associateBy { it.challengeId } }
                    .getOrElse {
                        resolutions.forEach(candidateStabilizer::requeue)
                        handleGatewayFailure(it)
                        return@withWakeLock
                    }
                resolutions.forEach { resolution -> finalizeResolution(resolution, currentChallenges) }
            }
        } finally {
            candidateCycleRunning.set(false)
        }
    }

    private fun finalizeResolution(
        resolution: CandidateResolution,
        currentChallenges: Map<String, ActiveChallenge>,
    ) {
        val sourceEvents = resolution.entries.map { it.source }
            .distinctBy { it.sourceEventId to it.physicalBindingId }
        val current = currentChallenges[resolution.challenge.challengeId]
        val currentAttempt = current?.attempts?.firstOrNull { it.attemptId == resolution.attempt.attemptId }
        if (current == null || currentAttempt == null ||
            currentAttempt.state !in setOf("open", "candidate")
        ) {
            sourceEvents.forEach { source ->
                eventDatabase.markProcessed(source.sourceEventId, source.physicalBindingId)
                pendingSourceQueue.remove(source)
            }
            return
        }
        if (resolution.reason != null) {
            val success = reportAmbiguous(current, currentAttempt.attemptId, resolution.reason)
            if (success) sourceEvents.forEach { source ->
                eventDatabase.markProcessed(source.sourceEventId, source.physicalBindingId)
                pendingSourceQueue.remove(source)
            } else {
                candidateStabilizer.requeue(resolution)
                sourceEvents.forEach { source -> pendingSourceQueue.recordFailure(source) }
            }
            return
        }
        val selected = resolution.selected ?: return
        try {
            gateway.submitOtp(current, currentAttempt.attemptId, selected.source, selected.otp, resolution.profile)
            eventDatabase.markProcessed(selected.source.sourceEventId, selected.source.physicalBindingId)
            pendingSourceQueue.remove(selected.source)
            updateChannelStatus(selected.source.channel, "submitted")
        } catch (error: Exception) {
            if (isRetryable(error)) {
                candidateStabilizer.requeue(resolution)
                pendingSourceQueue.recordFailure(selected.source)
            } else {
                eventDatabase.markProcessed(selected.source.sourceEventId, selected.source.physicalBindingId)
                pendingSourceQueue.remove(selected.source)
            }
            handleGatewayFailure(error, updateEnrollment = false)
        }
    }

    private fun safeSmsRecovery() {
        if (stopping || reloading || !hasPermission(Manifest.permission.READ_SMS)) return
        withWakeLock {
            runCatching {
                SmsSourceReader.queryRecent(this, secureStore, eventDatabase).forEach { source ->
                    if (!pendingSourceQueue.enqueue(source)) return@forEach
                    processQueuedSource(source)
                }
                if (configuration.profiles(Channel.SMS).isNotEmpty()) updateChannelStatus(Channel.SMS, "listening")
            }.onFailure { statusStore.update { it.copy(sms = "unavailable", lastError = "SMS provider recovery unavailable") } }
        }
    }

    private fun safeEmailCycle() {
        if (!emailCycleRunning.compareAndSet(false, true)) return
        try {
            withWakeLock {
                val emailProfiles = configuration.profiles(Channel.EMAIL)
                if (emailProfiles.isEmpty()) {
                    statusStore.update { it.copy(imap = "not_configured") }
                    return@withWakeLock
                }
                emailProfiles.mapNotNull { it.selectors.mailboxConnectionId }.distinct().forEach { connectionId ->
                    val mailbox = configuration.mailbox(connectionId) ?: return@forEach
                    val source = ImapMailboxSource(this, mailbox, secureStore, eventDatabase)
                    val messages = runCatching { source.waitForIdle() }.getOrElse { source.pollUnseen() }
                    val retention = emailProfiles
                        .filter { it.selectors.mailboxConnectionId == connectionId }
                        .maxOfOrNull { it.timing.sourceRetentionSeconds }
                        ?: 600
                    messages.forEach { message ->
                        val candidate = SourceCandidate(
                            channel = Channel.EMAIL,
                            sourceEventId = message.sourceEventId,
                            body = message.body,
                            physicalBindingId = configuration.physicalBindings.firstOrNull {
                                it.channel == Channel.EMAIL && it.localIdentifier == connectionId && it.enabled
                            }?.physicalBindingId,
                            sender = message.sender,
                            recipient = message.recipient,
                            deliveredTo = message.deliveredTo,
                            originalRecipient = message.originalRecipient,
                            recipientAddresses = message.recipientAddresses,
                            mailboxConnectionId = message.connectionId,
                            subject = message.subject,
                            providerMessageId = message.providerMessageId,
                            sourceCursor = message.sourceCursor,
                            orderSource = OrderSource.SOURCE_CURSOR,
                            orderValue = message.sourceCursor.value,
                            representation = "imap",
                            receivedAt = message.receivedAt,
                            observedAt = Instant.now(),
                            // Expiry is based on mailbox arrival, never on
                            // the worker's observation time.
                            sourceExpiresAt = message.receivedAt.plusSeconds(retention.toLong()),
                        )
                        if (!pendingSourceQueue.enqueue(candidate)) return@forEach
                        when (safelyProcessSource(candidate)) {
                            SourceProcessResult.COMPLETE -> {
                                eventDatabase.markProcessed(candidate.sourceEventId, candidate.physicalBindingId)
                                pendingSourceQueue.remove(candidate)
                                source.markProcessed(message)
                            }
                            SourceProcessResult.RETRY -> pendingSourceQueue.recordFailure(candidate)
                            SourceProcessResult.KEEP -> Unit
                        }
                    }
                }
                updateChannelStatus(Channel.EMAIL, "listening")
            }
        } catch (error: Exception) {
            statusStore.update { it.copy(imap = "unavailable", lastError = "IMAP source unavailable") }
        } finally {
            emailCycleRunning.set(false)
        }
    }

    private fun safeHeartbeat() {
        if (stopping || reloading) return
        withWakeLock {
            try {
                if (!configuration.configured || !gateway.hasDeviceToken()) return@withWakeLock
                val heartbeat = buildHeartbeat()
                gateway.heartbeat(heartbeat)
                runCatching { deviceWebSocket?.sendText(heartbeatEnvelope(heartbeat)) }
                statusStore.update { it.copy(gateway = "connected") }
                openDeviceStream()
                scheduleRecoveryAlarm(60L)
            } catch (error: Exception) {
                handleGatewayFailure(error)
                scheduleSessionRetry()
            }
        }
    }

    private fun buildHeartbeat(): DeviceHeartbeat {
        val readiness = configuration.profiles().map { profile ->
            val ready = profileReady(profile)
            ProfileReadiness(
                sourceProfileId = profile.sourceProfileId,
                revision = profile.revision,
                ready = ready.first,
                reason = ready.second,
            )
        }
        runCatching {
            eventDatabase.setState(
                PROFILE_READINESS_STATE_KEY,
                JSONArray().also { values ->
                    readiness.forEach { value ->
                        values.put(
                            JSONObject()
                                .put("source_profile_id", value.sourceProfileId)
                                .put("revision", value.revision)
                                .put("ready", value.ready)
                                .putOpt("reason", value.reason),
                        )
                    }
                }.toString(),
            )
        }
        return DeviceHeartbeat(
            deviceId = configuration.deviceId,
            connectivity = if (isNetworkAvailable()) "connected" else "offline",
            batteryPercent = batteryPercent(),
            charging = isCharging(),
            appVersion = BuildConfig.VERSION_NAME,
            grantedPermissions = mapOf(
                "receive_sms" to hasPermission(Manifest.permission.RECEIVE_SMS),
                "read_sms" to hasPermission(Manifest.permission.READ_SMS),
                "notification_listener" to hasNotificationAccess(),
                "post_notifications" to notificationsReady(),
                "battery_optimization_exempt" to batteryOptimizationExempt(),
            ),
            profiles = readiness,
            clockSkewSeconds = 0.0,
            idempotencyKey = "heartbeat-${System.currentTimeMillis() / 30_000L}",
            batteryOptimizationExempt = batteryOptimizationExempt(),
            notificationAccessGranted = hasNotificationAccess(),
            readSmsGranted = hasPermission(Manifest.permission.READ_SMS),
        )
    }

    private fun profileReady(profile: SourceProfile): Pair<Boolean, String?> {
        val selectors = profile.selectors
        val binding = configuration.physicalBinding(profile.physicalBindingId)
            ?: return false to "physical source binding is not selected on this device"
        if (binding.channel != profile.channel) {
            return false to "local physical binding channel does not match the assigned profile"
        }
        return when (profile.channel) {
            Channel.SMS -> {
                val direct = selectors.lineFingerprint == null &&
                    hasPermission(Manifest.permission.RECEIVE_SMS) &&
                    hasPermission(Manifest.permission.READ_SMS) &&
                    (selectors.subscriptionId == null || binding.localIdentifier == selectors.subscriptionId) &&
                    smsSubscriptionReady(selectors.subscriptionId ?: binding.localIdentifier)
                val fallback = selectors.packageName != null && selectors.signingCertificateSha256 != null &&
                    hasNotificationAccess() &&
                    binding.fallbackPackageName == selectors.packageName &&
                    binding.fallbackSigningCertificateSha256.equals(
                        selectors.signingCertificateSha256,
                        ignoreCase = true,
                    ) &&
                    smsSubscriptionReady(binding.localIdentifier, requireSingle = true) &&
                    installedPackageCertificateSha256(selectors.packageName)?.equals(
                        selectors.signingCertificateSha256,
                        ignoreCase = true,
                    ) == true
                if (direct || fallback) true to null
                else false to "SMS permission, subscription identity, or approved SMS notification fallback is unavailable"
            }
            Channel.EMAIL -> {
                val mailbox = selectors.mailboxConnectionId?.let(configuration::mailbox)
                if (binding.localIdentifier == selectors.mailboxConnectionId &&
                    mailbox != null && secureStore.mailboxPassword(mailbox.connectionId) != null &&
                    mailbox.host.isNotBlank() && mailbox.port in 1..65_535
                ) true to null
                else false to "mailbox credentials or connection are not configured locally"
            }
            Channel.PUSH_OTP -> {
                if (binding.localIdentifier == selectors.packageName &&
                    binding.signingCertificateSha256.equals(selectors.signingCertificateSha256, ignoreCase = true) &&
                    hasNotificationAccess() &&
                    installedPackageCertificateSha256(selectors.packageName.orEmpty())
                        ?.equals(selectors.signingCertificateSha256, ignoreCase = true) == true
                ) true to null
                else false to "approved push package, signing certificate, or notification access is unavailable"
            }
        }
    }

    private fun heartbeatEnvelope(heartbeat: DeviceHeartbeat): String = JSONObject()
        .put("event_version", 2)
        .put("event_type", "device.heartbeat")
        .put("device_id", heartbeat.deviceId)
        .put("connectivity", heartbeat.connectivity)
        .put("battery_percent", heartbeat.batteryPercent)
        .put("charging", heartbeat.charging)
        .put("app_version", heartbeat.appVersion)
        .put("granted_permissions", JSONObject(heartbeat.grantedPermissions))
        .put("profiles", JSONArray().also { array ->
            heartbeat.profiles.forEach { profile ->
                array.put(
                    JSONObject()
                        .put("source_profile_id", profile.sourceProfileId)
                        .put("revision", profile.revision)
                        .put("ready", profile.ready),
                )
            }
        })
        .put("clock_skew_seconds", heartbeat.clockSkewSeconds)
        .put("battery_optimization_exempt", heartbeat.batteryOptimizationExempt)
        .put("notification_access_granted", heartbeat.notificationAccessGranted)
        .put("read_sms_granted", heartbeat.readSmsGranted)
        .put("idempotency_key", heartbeat.idempotencyKey)
        .toString()

    private fun reportAmbiguous(challenge: ActiveChallenge, attemptId: String, reason: String): Boolean =
        runCatching {
            gateway.reportAmbiguous(challenge, attemptId, reason.take(160))
            true
        }.getOrElse {
            handleGatewayFailure(it, updateEnrollment = false)
            false
        }

    private fun updateChannelStatus(channel: Channel, value: String) {
        statusStore.update {
            when (channel) {
                Channel.SMS -> it.copy(sms = value)
                Channel.EMAIL -> it.copy(imap = value)
                Channel.PUSH_OTP -> it.copy(push = value)
            }
        }
    }

    private fun persistedGatewayCursor(): Long {
        eventDatabase.state(GATEWAY_EVENT_CURSOR_KEY)?.let {
            return it.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
        }
        val legacy = secureStore.get("event_cursor")?.toLongOrNull()?.coerceAtLeast(0L)
        if (legacy != null) {
            eventDatabase.setState(GATEWAY_EVENT_CURSOR_KEY, legacy.toString())
            secureStore.delete("event_cursor")
            return legacy
        }
        return 0L
    }

    private fun hasPermission(permission: String): Boolean =
        ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED

    private fun notificationsReady(): Boolean = Build.VERSION.SDK_INT < 33 || hasPermission(Manifest.permission.POST_NOTIFICATIONS)

    private fun hasNotificationAccess(): Boolean {
        val enabled = Settings.Secure.getString(contentResolver, "enabled_notification_listeners") ?: return false
        return enabled.split(':').any { it.startsWith("$packageName/") }
    }

    private fun batteryOptimizationExempt(): Boolean = runCatching {
        Build.VERSION.SDK_INT < 23 || powerManager.isIgnoringBatteryOptimizations(packageName)
    }.getOrDefault(false)

    private fun installedPackageCertificateSha256(packageName: String): String? {
        if (packageName.isBlank()) return null
        return runCatching {
            val info = if (Build.VERSION.SDK_INT >= 28) {
                packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
            }
            val signatures = if (Build.VERSION.SDK_INT >= 28) {
                info.signingInfo?.apkContentsSigners?.toList().orEmpty()
            } else {
                @Suppress("DEPRECATION")
                info.signatures?.toList().orEmpty()
            }
            signatures.firstOrNull()?.let { signature ->
                java.security.MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                    .joinToString("") { byte -> "%02x".format(byte) }
            }
        }.getOrNull()
    }

    private fun hasTelephony(): Boolean = packageManager.hasSystemFeature("android.hardware.telephony")

    private fun smsSubscriptionReady(expectedSubscriptionId: String?, requireSingle: Boolean = false): Boolean {
        if (!hasTelephony()) return false
        return try {
            val subscriptions = getSystemService(SubscriptionManager::class.java)
                ?.activeSubscriptionInfoList
                .orEmpty()
            if (requireSingle && subscriptions.size != 1) return false
            when {
                expectedSubscriptionId != null -> subscriptions.any { it.subscriptionId.toString() == expectedSubscriptionId }
                else -> subscriptions.size == 1
            }
        } catch (_: SecurityException) {
            false
        }
    }

    private fun isNetworkAvailable(): Boolean = runCatching {
        val network = connectivityManager.activeNetwork
        network != null && connectivityManager.getNetworkCapabilities(network)
            ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
    }.getOrDefault(false)

    private fun batteryPercent(): Int = getSystemService(BatteryManager::class.java)
        .getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY).coerceIn(0, 100)

    private fun isCharging(): Boolean {
        val battery = registerReceiver(null, android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val state = battery?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        return state == BatteryManager.BATTERY_STATUS_CHARGING || state == BatteryManager.BATTERY_STATUS_FULL
    }

    private fun withWakeLock(block: () -> Unit) {
        val wakeLock = partialWakeLock
        if (wakeLock == null) {
            block()
            return
        }
        runCatching { if (!wakeLock.isHeld) wakeLock.acquire(WAKE_LOCK_TIMEOUT_MS) }
        try {
            block()
        } finally {
            runCatching { if (wakeLock.isHeld) wakeLock.release() }
        }
    }

    private fun registerNetworkRecovery() {
        runCatching {
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (!stopping) executor.execute {
                        sessionRetryScheduled.set(false)
                        establishSession()
                        safeQueuedSourceCycle()
                        safeCandidateCycle()
                    }
                }

                override fun onLost(network: Network) {
                    if (!stopping) statusStore.update { it.copy(gateway = "offline") }
                }
            }
            connectivityManager.registerDefaultNetworkCallback(callback)
            networkCallback = callback
        }
    }

    private fun scheduleRecoveryAlarm(delaySeconds: Long) {
        if (!::configuration.isInitialized || stopping) return
        runCatching {
            val alarmManager = getSystemService(AlarmManager::class.java) ?: return
            val pendingIntent = recoveryPendingIntent()
            alarmManager.setAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + delaySeconds.coerceAtLeast(1L) * 1_000L,
                pendingIntent,
            )
        }
    }

    private fun cancelRecoveryAlarm() {
        runCatching { getSystemService(AlarmManager::class.java)?.cancel(recoveryPendingIntent()) }
    }

    private fun recoveryPendingIntent(): PendingIntent = PendingIntent.getBroadcast(
        this,
        RECOVERY_REQUEST_CODE,
        Intent(this, RecoveryAlarmReceiver::class.java).setAction(ACTION_RECOVERY),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun handleGatewayFailure(error: Throwable, updateEnrollment: Boolean = true) {
        if (updateEnrollment && error is GatewayException && error.statusCode in setOf(401, 403)) {
            clearAllEnrollmentState()
            statusStore.update { it.copy(enrollment = "revoked") }
        }
        statusStore.update { it.copy(gateway = "unavailable", lastError = safeMessage(error)) }
    }

    private fun isRetryable(error: Throwable): Boolean =
        error is GatewayException && error.statusCode in setOf(408, 425, 429, 500, 502, 503, 504) ||
            error is java.io.IOException || error is java.net.SocketException

    private fun safeMessage(error: Throwable): String {
        val code = (error as? GatewayException)?.errorCode
            ?.takeIf { it.matches(Regex("[A-Za-z0-9_.-]{1,64}")) }
        return if (code == null) error::class.java.simpleName.take(80) else "gateway-$code"
    }

    private fun clearReenrollmentState() {
        secureStore.clearReenrollmentState()
        pendingSourceQueue.clear()
        eventDatabase.clear()
        candidateStabilizer.clear()
    }

    private fun clearAllEnrollmentState() {
        clearReenrollmentState()
        secureStore.delete("local_configuration")
    }

    private fun startForegroundCompat() {
        val pending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification: Notification = NotificationCompat.Builder(this, NOTIFICATION_CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle(getString(R.string.app_name))
            .setContentText("Authentication capability service is active")
            .setOngoing(true)
            .setContentIntent(pending)
            .build()
        val type = if (Build.VERSION.SDK_INT >= 34) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
        } else {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        }
        startForeground(NOTIFICATION_ID, notification, type)
    }

    private fun createNotificationChannel() {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(
                NOTIFICATION_CHANNEL,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply { description = getString(R.string.notification_channel_description) },
        )
    }

    private data class SourceMatch(
        val challenge: ActiveChallenge,
        val attempt: DeliveryAttempt,
        val profile: SourceProfile,
        val baselineUnprovable: Boolean = false,
    )

    private enum class SourceProcessResult { KEEP, COMPLETE, RETRY }

    companion object {
        const val ACTION_SOURCE = "com.riftweld.authenticator.SOURCE_V2"
        const val ACTION_RELOAD_CONFIGURATION = "com.riftweld.authenticator.RELOAD_CONFIGURATION_V2"
        const val ACTION_RECOVERY = "com.riftweld.authenticator.RECOVERY_V2"
        const val EXTRA_SOURCE_EVENT_ID = "source_event_id"
        private const val NOTIFICATION_CHANNEL = "authentication-capability-v2"
        private const val NOTIFICATION_ID = 401
        private const val RECOVERY_REQUEST_CODE = 402
        private const val WAKE_LOCK_TIMEOUT_MS = 25_000L
        private const val GATEWAY_EVENT_CURSOR_KEY = "gateway_event_cursor"
        private const val PROFILE_READINESS_STATE_KEY = "profile_readiness"
    }
}
