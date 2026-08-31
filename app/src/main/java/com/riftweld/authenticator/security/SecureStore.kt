package com.riftweld.authenticator.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Mac
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Keystore-backed encrypted storage for configuration, cursors and short
 * lived source material.  The preference file contains ciphertext only; it
 * is not a source of truth for gateway authorization.
 */
class SecureStore(context: Context) {
    private val preferences = context.getSharedPreferences("encrypted_state_v2", Context.MODE_PRIVATE)
    private val keyAlias = "riftweld_authenticator_v2_state_key"
    private val fingerprintKeyAlias = "riftweld_authenticator_v2_fingerprint_key"

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(keyAlias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(false)
                .build(),
        )
        return generator.generateKey()
    }

    private fun fingerprintKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getKey(fingerprintKeyAlias, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
            "AndroidKeyStore",
        )
        generator.init(
            KeyGenParameterSpec.Builder(
                fingerprintKeyAlias,
                KeyProperties.PURPOSE_SIGN,
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build(),
        )
        return generator.generateKey()
    }

    @Synchronized
    fun put(name: String, value: String) {
        require(name.matches(Regex("[a-zA-Z0-9_.:-]{1,128}"))) { "invalid secure storage key" }
        check(
            preferences.edit()
                .putString(name, encrypt(value))
                .commit(),
        ) { "encrypted state could not be persisted" }
    }

    /** Encrypts a value for storage in a database or other local container. */
    @Synchronized
    fun encrypt(value: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val payload = cipher.iv + cipher.doFinal(value.toByteArray(StandardCharsets.UTF_8))
        return Base64.encodeToString(payload, Base64.NO_WRAP)
    }

    @Synchronized
    fun get(name: String): String? {
        val encoded = preferences.getString(name, null) ?: return null
        return decrypt(encoded)
    }

    /** Decrypts a value previously returned by [encrypt]. */
    @Synchronized
    fun decrypt(encoded: String): String? = try {
        val payload = Base64.decode(encoded, Base64.NO_WRAP)
        if (payload.size <= GCM_NONCE_BYTES) {
            null
        } else {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                key(),
                GCMParameterSpec(128, payload.copyOfRange(0, GCM_NONCE_BYTES)),
            )
            String(cipher.doFinal(payload.copyOfRange(GCM_NONCE_BYTES, payload.size)), StandardCharsets.UTF_8)
        }
    } catch (_: Exception) {
        null
    }

    @Synchronized
    fun delete(name: String) {
        check(preferences.edit().remove(name).commit()) { "encrypted state could not be removed" }
    }

    fun putMailboxPassword(connectionId: String, password: String) {
        put("mailbox_password:$connectionId", password)
    }

    fun mailboxPassword(connectionId: String): String? = get("mailbox_password:$connectionId")

    fun clearEnrollmentState() {
        clearReenrollmentState()
        delete("local_configuration")
    }

    /**
     * Removes credentials, assignments, cursors and source material before a
     * fresh enrollment while retaining the operator-entered gateway
     * configuration.  This is intentionally separate from
     * [clearEnrollmentState], because a changed gateway must not cause the
     * newly entered URL and CA to disappear before enrollment is retried.
     */
    @Synchronized
    fun clearReenrollmentState() {
        delete("device_token")
        delete("assignment_signing_public_key_base64")
        clearDeviceCertificate()
        delete("event_cursor")
        val staleKeys = preferences.all.keys.filter { key ->
            key.startsWith("mailbox_password:") ||
                key.startsWith("imap_cursor:") ||
                key == "pending_source_queue_v2" ||
                key == "sms_observation_sequence" ||
                key == "notification_observation_sequence"
        }
        if (staleKeys.isNotEmpty()) {
            val editor = staleKeys.fold(preferences.edit()) { current, key -> current.remove(key) }
            check(editor.commit()) {
                "encrypted source state could not be removed"
            }
        }
    }

    fun clearDeviceCertificate() {
        delete("device_certificate_chain_pem")
        delete("device_certificate_serial")
        delete("device_certificate_expires_at")
        delete("device_certificate_fingerprint_sha256")
    }

    /**
     * Commits the gateway credential set as one encrypted preference
     * transaction.  Rotation deliberately changes the token and certificate
     * together; separate commits could leave a process-crash window with a
     * token from one credential pair and a certificate from another.
     */
    @Synchronized
    fun storeDeviceCredential(
        token: String,
        chainPem: String,
        serial: String,
        expiresAt: String,
        fingerprintSha256: String,
        assignmentSigningKey: String,
    ) {
        require(token.isNotBlank()) { "device token is required" }
        require(chainPem.isNotBlank()) { "device certificate chain is required" }
        require(serial.isNotBlank()) { "device certificate serial is required" }
        require(expiresAt.isNotBlank()) { "device certificate expiry is required" }
        require(fingerprintSha256.isNotBlank()) { "device certificate fingerprint is required" }
        require(assignmentSigningKey.isNotBlank()) { "assignment signing key is required" }
        val editor = preferences.edit()
            .putString("device_token", encrypt(token))
            .putString("device_certificate_chain_pem", encrypt(chainPem))
            .putString("device_certificate_serial", encrypt(serial))
            .putString("device_certificate_expires_at", encrypt(expiresAt))
            .putString("device_certificate_fingerprint_sha256", encrypt(fingerprintSha256))
            .putString("assignment_signing_public_key_base64", encrypt(assignmentSigningKey))
        check(editor.commit()) { "encrypted device credential could not be persisted" }
    }

    fun storeDeviceCertificate(
        chainPem: String,
        serial: String,
        expiresAt: String,
        fingerprintSha256: String,
    ) {
        put("device_certificate_chain_pem", chainPem)
        put("device_certificate_serial", serial)
        put("device_certificate_expires_at", expiresAt)
        put("device_certificate_fingerprint_sha256", fingerprintSha256)
    }

    fun deviceCertificateChain(): String? = get("device_certificate_chain_pem")

    fun deviceCertificateExpiresAt(): String? = get("device_certificate_expires_at")

    fun deviceCertificateFingerprint(): String? = get("device_certificate_fingerprint_sha256")

    fun deviceToken(): String? = get("device_token")

    fun setDeviceToken(token: String) = put("device_token", token)

    fun eventCursor(): Long = get("event_cursor")?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L

    fun setEventCursor(cursor: Long) {
        require(cursor >= 0) { "cursor must not be negative" }
        put("event_cursor", cursor.toString())
    }

    /** Atomic persisted monotonic counter used when a provider has no ID. */
    fun nextCounter(name: String): Long {
        require(name.matches(Regex("[a-zA-Z0-9_.:-]{1,128}"))) { "invalid counter name" }
        synchronized(COUNTER_LOCK) {
            val next = (get(name)?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L) + 1L
            put(name, next.toString())
            return next
        }
    }

    fun fingerprint(value: String): String = Mac.getInstance("HmacSHA256").run {
        init(fingerprintKey())
        doFinal(value.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { byte -> "%02x".format(byte) }
    }

    companion object {
        private const val GCM_NONCE_BYTES = 12
        private val COUNTER_LOCK = Any()
    }
}

/** Non-exportable device key used for CSR generation and mTLS signatures. */
class DeviceIdentity {
    private val alias = "riftweld_authenticator_v2_device_key"

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun ensureKey() {
        val keyStore = keyStore()
        if (keyStore.containsAlias(alias)) return
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
                .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                .setKeySize(256)
                .build(),
        )
        generator.generateKey()
    }

    fun publicKeyBase64(): String {
        ensureKey()
        return Base64.encodeToString(publicKeyDer(), Base64.NO_WRAP)
    }

    /**
     * Builds a PKCS#10 certificate-signing request without exporting the
     * Keystore private key.  The request's subject is bound to the device ID;
     * the gateway must verify both that binding and the CSR signature before
     * issuing a device certificate.
     */
    fun certificateSigningRequest(deviceId: String): String {
        require(deviceId.isNotBlank()) { "device ID is required for CSR" }
        val requestInfo = CsrDer.sequence(
            CsrDer.integer(0),
            CsrDer.subject(deviceId),
            publicKeyDer(),
            CsrDer.contextSpecificConstructed(0, ByteArray(0)),
        )
        val signature = sign(requestInfo)
        val request = CsrDer.sequence(
            requestInfo,
            CsrDer.sequence(CsrDer.oid(CsrDer.ECDSA_WITH_SHA256_OID)),
            CsrDer.bitString(signature),
        )
        val encoded = Base64.encodeToString(request, Base64.NO_WRAP)
        return buildString {
            append("-----BEGIN CERTIFICATE REQUEST-----\n")
            encoded.chunked(64).forEach { append(it).append('\n') }
            append("-----END CERTIFICATE REQUEST-----\n")
        }
    }

    private fun publicKeyDer(): ByteArray {
        ensureKey()
        return keyStore().getCertificate(alias).publicKey.encoded
    }

    fun privateKey(): java.security.PrivateKey {
        ensureKey()
        return keyStore().getKey(alias, null) as java.security.PrivateKey
    }

    fun reset() {
        keyStore().deleteEntry(alias)
    }

    fun sign(payload: ByteArray): ByteArray {
        ensureKey()
        val signature = java.security.Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey())
        signature.update(payload)
        return signature.sign()
    }
}

/** Minimal DER encoder for the fixed PKCS#10 structures used by enrollment. */
private object CsrDer {
    const val ECDSA_WITH_SHA256_OID = "1.2.840.10045.4.3.2"

    fun sequence(vararg values: ByteArray): ByteArray = tlv(0x30, values.fold(ByteArray(0)) { result, value -> result + value })

    fun integer(value: Int): ByteArray = tlv(0x02, byteArrayOf(value.toByte()))

    fun subject(commonName: String): ByteArray {
        val attribute = sequence(
            oid("2.5.4.3"),
            tlv(0x0C, commonName.toByteArray(StandardCharsets.UTF_8)),
        )
        return sequence(set(attribute))
    }

    fun set(value: ByteArray): ByteArray = tlv(0x31, value)

    fun contextSpecificConstructed(tagNumber: Int, value: ByteArray): ByteArray =
        tlv(0xA0 or tagNumber, value)

    fun oid(value: String): ByteArray {
        val components = value.split('.').map { it.toLong() }
        require(components.size >= 2) { "invalid OID" }
        val body = byteArrayOf((components[0] * 40 + components[1]).toByte()) +
            components.drop(2).fold(ByteArray(0)) { result, component -> result + base128(component) }
        return tlv(0x06, body)
    }

    fun bitString(value: ByteArray): ByteArray = tlv(0x03, byteArrayOf(0) + value)

    private fun base128(value: Long): ByteArray {
        require(value >= 0) { "OID component must be non-negative" }
        var remaining = value
        val bytes = ArrayList<Byte>()
        bytes.add((remaining and 0x7F).toByte())
        remaining = remaining ushr 7
        while (remaining > 0) {
            bytes.add(0, ((remaining and 0x7F) or 0x80).toByte())
            remaining = remaining ushr 7
        }
        return bytes.toByteArray()
    }

    private fun tlv(tag: Int, value: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + length(value.size) + value

    private fun length(size: Int): ByteArray {
        require(size >= 0) { "negative DER length" }
        if (size < 128) return byteArrayOf(size.toByte())
        var remaining = size
        val bytes = ArrayList<Byte>()
        while (remaining > 0) {
            bytes.add(0, (remaining and 0xFF).toByte())
            remaining = remaining ushr 8
        }
        return byteArrayOf((0x80 or bytes.size).toByte()) + bytes.toByteArray()
    }
}
