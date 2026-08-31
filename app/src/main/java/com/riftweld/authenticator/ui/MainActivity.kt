package com.riftweld.authenticator.ui

import android.Manifest
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.app.KeyguardManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.riftweld.authenticator.model.Channel
import com.riftweld.authenticator.model.LocalConfiguration
import com.riftweld.authenticator.model.LocalMailboxConnection
import com.riftweld.authenticator.model.LocalPhysicalBinding
import com.riftweld.authenticator.model.StatusSnapshot
import com.riftweld.authenticator.model.StatusStore
import com.riftweld.authenticator.network.CapabilityGatewayClient
import com.riftweld.authenticator.network.GatewayException
import com.riftweld.authenticator.security.DeviceIdentity
import com.riftweld.authenticator.security.SecureStore
import com.riftweld.authenticator.service.CapabilityForegroundService
import com.riftweld.authenticator.source.LocalEventDatabase
import com.riftweld.authenticator.source.PendingSourceQueue
import java.util.UUID
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { AuthenticatorScreen() }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AuthenticatorScreen() {
    val context = LocalContext.current
    val secureStore = remember { SecureStore(context) }
    var configuration by remember { mutableStateOf(LocalConfiguration.load(context)) }
    var status by remember { mutableStateOf(StatusStore(context).read()) }
    var gatewayUrl by remember { mutableStateOf(configuration.gatewayBaseUrl) }
    var gatewayCa by remember { mutableStateOf(configuration.gatewayCaPem) }
    var gatewayCaFingerprint by remember { mutableStateOf(configuration.gatewayCaFingerprintSha256) }
    var deviceId by remember {
        mutableStateOf(configuration.deviceId.ifBlank { "device-${UUID.randomUUID()}" })
    }
    var enrollmentToken by remember { mutableStateOf("") }
    var mailboxId by remember { mutableStateOf("") }
    var mailboxHost by remember { mutableStateOf("") }
    var mailboxUsername by remember { mutableStateOf("") }
    var mailboxPassword by remember { mutableStateOf("") }
    var mailboxName by remember { mutableStateOf("INBOX") }
    var bindingId by remember { mutableStateOf("") }
    var bindingChannel by remember { mutableStateOf("sms") }
    var bindingIdentifier by remember { mutableStateOf("") }
    var bindingCertificate by remember { mutableStateOf("") }
    var bindingFallbackPackage by remember { mutableStateOf("") }
    var bindingFallbackCertificate by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    var pendingProvisioningAction by remember { mutableStateOf<(() -> Unit)?>(null) }
    val executor = remember { Executors.newSingleThreadExecutor() }
    val credentialLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val action = pendingProvisioningAction
        pendingProvisioningAction = null
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            action?.invoke()
        } else {
            message = "Device authentication was cancelled or failed."
        }
    }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        status = StatusStore(context).read()
    }

    fun saveGateway(resetSources: Boolean = false): LocalConfiguration {
        val next = configuration.copy(
            gatewayBaseUrl = gatewayUrl.trim().trimEnd('/'),
            gatewayCaPem = gatewayCa.trim(),
            gatewayCaFingerprintSha256 = gatewayCaFingerprint.trim().lowercase(),
            deviceId = deviceId.trim(),
            assignments = if (resetSources) emptyList() else configuration.assignments,
            mailboxes = if (resetSources) emptyList() else configuration.mailboxes,
            physicalBindings = if (resetSources) emptyList() else configuration.physicalBindings,
        )
        LocalConfiguration.save(context, next)
        configuration = next
        return next
    }

    fun authenticateForProvisioning(action: () -> Unit) {
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        if (keyguard?.isDeviceSecure != true) {
            message = "Set a secure screen lock before changing provisioning settings."
            return
        }
        val intent = keyguard.createConfirmDeviceCredentialIntent(
            "Authorize Riftweld provisioning",
            "Authenticate to change gateway, mailbox, or source-binding settings.",
        )
        if (intent == null) {
            message = "Device credential authentication is unavailable."
            return
        }
        pendingProvisioningAction = action
        credentialLauncher.launch(intent)
    }

    Scaffold(
        topBar = { TopAppBar(title = { Text("Riftweld Authenticator") }) },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Spacer(Modifier.height(4.dp))
                Text("Shared multi-program OTP capability", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Provision source profiles locally; the gateway supplies workspace-scoped assignments. OTPs and message content are never shown here.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            item {
                SetupGatewayCard(
                    gatewayUrl = gatewayUrl,
                    onGatewayUrl = { gatewayUrl = it },
                    gatewayCa = gatewayCa,
                    onGatewayCa = { gatewayCa = it },
                    gatewayCaFingerprint = gatewayCaFingerprint,
                    onGatewayCaFingerprint = { gatewayCaFingerprint = it },
                    deviceId = deviceId,
                    onDeviceId = { deviceId = it },
                    enrollmentToken = enrollmentToken,
                    onEnrollmentToken = { enrollmentToken = it },
                    onSave = {
                        authenticateForProvisioning {
                            runCatching {
                                saveGateway()
                                message = "Gateway settings saved."
                            }.onFailure { message = "Gateway settings could not be saved." }
                        }
                    },
                    onEnroll = {
                            val token = enrollmentToken
                        if (token.isBlank()) {
                            message = "Enter the one-use enrollment token."
                        } else {
                            authenticateForProvisioning {
                                runCatching {
                                    // A fresh enrollment must not inherit old
                                    // assignments, mailbox credentials,
                                    // cursors, queued source bodies, or event
                                    // deduplication state.
                                    secureStore.clearReenrollmentState()
                                    val queue = PendingSourceQueue(context, secureStore)
                                    try {
                                        queue.clear()
                                    } finally {
                                        queue.close()
                                    }
                                    val eventDatabase = LocalEventDatabase(context)
                                    try {
                                        eventDatabase.clear()
                                    } finally {
                                        eventDatabase.close()
                                    }
                                    saveGateway(resetSources = true)
                                }.onFailure {
                                    message = "Previous enrollment state could not be cleared."
                                }.onSuccess {
                                    val next = configuration
                                    enrollmentToken = ""
                                    message = "Enrollment in progress."
                                    executor.execute {
                                        val result = runCatching {
                                            CapabilityGatewayClient(next, secureStore, DeviceIdentity()).enroll(token)
                                        }
                                        android.os.Handler(android.os.Looper.getMainLooper()).post {
                                            result.onSuccess {
                                                status = StatusStore(context).read().copy(enrollment = "active")
                                                message = "Device enrolled."
                                                ContextCompat.startForegroundService(
                                                    context,
                                                    Intent(context, CapabilityForegroundService::class.java),
                                                )
                                            }.onFailure {
                                                message = if (it is GatewayException) "Gateway enrollment was rejected." else "Gateway enrollment failed."
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                )
            }
            item {
                MailboxCard(
                    mailboxId = mailboxId,
                    onMailboxId = { mailboxId = it },
                    host = mailboxHost,
                    onHost = { mailboxHost = it },
                    username = mailboxUsername,
                    onUsername = { mailboxUsername = it },
                    password = mailboxPassword,
                    onPassword = { mailboxPassword = it },
                    mailbox = mailboxName,
                    onMailbox = { mailboxName = it },
                    configured = configuration.mailboxes,
                    onSave = {
                        val id = mailboxId.trim()
                        if (id.isBlank() || mailboxHost.isBlank() || mailboxUsername.isBlank() || mailboxPassword.isBlank()) {
                            message = "Complete every mailbox field before saving."
                        } else {
                            authenticateForProvisioning {
                                val mailbox = LocalMailboxConnection(
                                    connectionId = id,
                                    host = mailboxHost.trim(),
                                    username = mailboxUsername.trim(),
                                    mailbox = mailboxName.trim().ifBlank { "INBOX" },
                                    passwordSecretName = "mailbox_password:$id",
                                )
                                secureStore.putMailboxPassword(id, mailboxPassword)
                                val next = configuration.copy(
                                    mailboxes = (configuration.mailboxes.filterNot { it.connectionId == id } + mailbox),
                                )
                                LocalConfiguration.save(context, next)
                                configuration = next
                                mailboxPassword = ""
                                message = "Mailbox metadata saved locally."
                            }
                        }
                    },
                )
            }
            item {
                PhysicalBindingCard(
                    bindingId = bindingId,
                    onBindingId = { bindingId = it },
                    channel = bindingChannel,
                    onChannel = { bindingChannel = it },
                    identifier = bindingIdentifier,
                    onIdentifier = { bindingIdentifier = it },
                    certificate = bindingCertificate,
                    onCertificate = { bindingCertificate = it },
                    fallbackPackage = bindingFallbackPackage,
                    onFallbackPackage = { bindingFallbackPackage = it },
                    fallbackCertificate = bindingFallbackCertificate,
                    onFallbackCertificate = { bindingFallbackCertificate = it },
                    configured = configuration.physicalBindings,
                    onSave = {
                        authenticateForProvisioning {
                            val id = bindingId.trim()
                            val channel = Channel.fromWire(bindingChannel.trim())
                            val identifier = bindingIdentifier.trim()
                            if (id.isBlank() || channel == null || identifier.isBlank()) {
                                message = "Enter a binding ID, channel (sms, email, or push_otp), and local identifier."
                            } else {
                                val binding = LocalPhysicalBinding(
                                    physicalBindingId = id,
                                    channel = channel,
                                    localIdentifier = identifier,
                                    fallbackPackageName = bindingFallbackPackage.trim().takeIf { it.isNotBlank() },
                                    fallbackSigningCertificateSha256 = bindingFallbackCertificate.trim()
                                        .takeIf { it.isNotBlank() },
                                    signingCertificateSha256 = bindingCertificate.trim().takeIf { it.isNotBlank() },
                                )
                                val next = configuration.copy(
                                    physicalBindings = configuration.physicalBindings
                                        .filterNot { it.physicalBindingId == id } + binding,
                                )
                                LocalConfiguration.save(context, next)
                                configuration = next
                                bindingCertificate = ""
                                bindingFallbackPackage = ""
                                bindingFallbackCertificate = ""
                                message = "Source binding saved locally."
                            }
                        }
                    },
                )
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        permissionLauncher.launch(
                            arrayOf(
                                Manifest.permission.RECEIVE_SMS,
                                Manifest.permission.READ_SMS,
                                Manifest.permission.READ_PHONE_STATE,
                            ) + if (android.os.Build.VERSION.SDK_INT >= 33) {
                                arrayOf(Manifest.permission.POST_NOTIFICATIONS)
                            } else emptyArray(),
                        )
                    }) { Text("Request source permissions") }
                    Button(onClick = {
                        context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                    }) { Text("Notification access") }
                }
            }
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Readiness", style = MaterialTheme.typography.titleMedium)
                        StatusCard(status)
                        Text("Assignments: ${configuration.assignments.size}")
                        Text("Mailboxes: ${configuration.mailboxes.size}")
                        if (configuration.assignments.isNotEmpty()) {
                            Text("Assigned profiles", style = MaterialTheme.typography.titleSmall)
                        }
                    }
                }
            }
            items(configuration.assignments, key = { it.assignmentId }) { assignment ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text(assignment.sourceProfile.label, style = MaterialTheme.typography.titleSmall)
                        Text("Workspace: ${assignment.sourceProfile.workspaceId}")
                        Text("Channel: ${assignment.sourceProfile.channel.wireValue}")
                        Text("Identity: ${assignment.sourceProfile.identityId}")
                    }
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        configuration = LocalConfiguration.load(context)
                        status = StatusStore(context).read()
                    }) { Text("Refresh") }
                    Button(onClick = {
                        ContextCompat.startForegroundService(
                            context,
                            Intent(context, CapabilityForegroundService::class.java),
                        )
                    }) { Text("Start relay") }
                }
                message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun SetupGatewayCard(
    gatewayUrl: String,
    onGatewayUrl: (String) -> Unit,
    gatewayCa: String,
    onGatewayCa: (String) -> Unit,
    gatewayCaFingerprint: String,
    onGatewayCaFingerprint: (String) -> Unit,
    deviceId: String,
    onDeviceId: (String) -> Unit,
    enrollmentToken: String,
    onEnrollmentToken: (String) -> Unit,
    onSave: () -> Unit,
    onEnroll: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Local gateway enrollment", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(gatewayUrl, onGatewayUrl, Modifier.fillMaxWidth(), label = { Text("HTTPS gateway URL") }, singleLine = true)
            OutlinedTextField(deviceId, onDeviceId, Modifier.fillMaxWidth(), label = { Text("Device ID") }, singleLine = true)
            OutlinedTextField(
                gatewayCa,
                onGatewayCa,
                Modifier.fillMaxWidth(),
                label = { Text("Pinned gateway CA PEM") },
                minLines = 3,
            )
            OutlinedTextField(
                gatewayCaFingerprint,
                onGatewayCaFingerprint,
                Modifier.fillMaxWidth(),
                label = { Text("Pinned gateway CA SHA-256 (optional)") },
                singleLine = true,
            )
            OutlinedTextField(
                enrollmentToken,
                onEnrollmentToken,
                Modifier.fillMaxWidth(),
                label = { Text("One-use enrollment token") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onSave) { Text("Save settings") }
                Button(onClick = onEnroll) { Text("Enroll device") }
            }
        }
    }
}

@Composable
private fun MailboxCard(
    mailboxId: String,
    onMailboxId: (String) -> Unit,
    host: String,
    onHost: (String) -> Unit,
    username: String,
    onUsername: (String) -> Unit,
    password: String,
    onPassword: (String) -> Unit,
    mailbox: String,
    onMailbox: (String) -> Unit,
    configured: List<LocalMailboxConnection>,
    onSave: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Local IMAP connections", style = MaterialTheme.typography.titleMedium)
            Text("Passwords stay in Keystore-protected storage and are never sent to the gateway.", style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(mailboxId, onMailboxId, Modifier.fillMaxWidth(), label = { Text("Connection ID") }, singleLine = true)
            OutlinedTextField(host, onHost, Modifier.fillMaxWidth(), label = { Text("IMAP TLS host") }, singleLine = true)
            OutlinedTextField(username, onUsername, Modifier.fillMaxWidth(), label = { Text("Mailbox username") }, singleLine = true)
            OutlinedTextField(mailbox, onMailbox, Modifier.fillMaxWidth(), label = { Text("Mailbox") }, singleLine = true)
            OutlinedTextField(password, onPassword, Modifier.fillMaxWidth(), label = { Text("App password") }, visualTransformation = PasswordVisualTransformation(), singleLine = true)
            Button(onClick = onSave) { Text("Save mailbox locally") }
            configured.forEach { value -> Text("${value.connectionId}: ${value.username}/${value.mailbox}") }
        }
    }
}

@Composable
private fun StatusCard(status: StatusSnapshot) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text("Enrollment: ${status.enrollment}")
        Text("Gateway: ${status.gateway}")
        Text("Relay: ${status.service}")
        Text("SMS: ${status.sms}")
        Text("IMAP: ${status.imap}")
        Text("Push OTP: ${status.push}")
        status.lastError?.let { Text("Last error: $it", color = MaterialTheme.colorScheme.error) }
    }
}

@Composable
private fun PhysicalBindingCard(
    bindingId: String,
    onBindingId: (String) -> Unit,
    channel: String,
    onChannel: (String) -> Unit,
    identifier: String,
    onIdentifier: (String) -> Unit,
    certificate: String,
    onCertificate: (String) -> Unit,
    fallbackPackage: String,
    onFallbackPackage: (String) -> Unit,
    fallbackCertificate: String,
    onFallbackCertificate: (String) -> Unit,
    configured: List<LocalPhysicalBinding>,
    onSave: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Local source bindings", style = MaterialTheme.typography.titleMedium)
            Text(
                "Map each gateway physical binding to this device. SMS uses the subscription ID and may also specify its SMS-app notification fallback; email uses the mailbox connection ID; push uses the package name.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedTextField(bindingId, onBindingId, Modifier.fillMaxWidth(), label = { Text("Physical binding ID") }, singleLine = true)
            OutlinedTextField(channel, onChannel, Modifier.fillMaxWidth(), label = { Text("Channel") }, singleLine = true)
            OutlinedTextField(identifier, onIdentifier, Modifier.fillMaxWidth(), label = { Text("Local identifier") }, singleLine = true)
            OutlinedTextField(certificate, onCertificate, Modifier.fillMaxWidth(), label = { Text("Package certificate SHA-256 (push) ") }, singleLine = true)
            OutlinedTextField(
                fallbackPackage,
                onFallbackPackage,
                Modifier.fillMaxWidth(),
                label = { Text("SMS fallback package (optional)") },
                singleLine = true,
            )
            OutlinedTextField(
                fallbackCertificate,
                onFallbackCertificate,
                Modifier.fillMaxWidth(),
                label = { Text("SMS fallback certificate SHA-256 (optional)") },
                singleLine = true,
            )
            Button(onClick = onSave) { Text("Save source binding") }
            configured.forEach { value ->
                Text("${value.physicalBindingId}: ${value.channel.wireValue}/${value.localIdentifier}")
            }
        }
    }
}
