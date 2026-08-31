package com.riftweld.authenticator.network

import com.riftweld.authenticator.model.LocalConfiguration
import com.riftweld.authenticator.security.DeviceIdentity
import com.riftweld.authenticator.security.SecureStore
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager

/** TLS context pinned to the operator-provided gateway CA. */
object TlsContextFactory {
    fun create(
        configuration: LocalConfiguration,
        secureStore: SecureStore,
        identity: DeviceIdentity,
        requireClientCertificate: Boolean,
    ): SSLSocketFactory {
        require(configuration.gatewayCaPem.isNotBlank()) { "a pinned gateway CA is required" }
        val certificateFactory = CertificateFactory.getInstance("X.509")
        val gatewayCertificate = certificateFactory.generateCertificate(
            ByteArrayInputStream(configuration.gatewayCaPem.toByteArray(StandardCharsets.UTF_8)),
        ) as? X509Certificate ?: throw IllegalArgumentException("pinned gateway certificate is not X.509")
        gatewayCertificate.checkValidity()
        require(gatewayCertificate.basicConstraints >= 0) {
            "pinned gateway certificate must be a CA"
        }
        val caKeyUsage = gatewayCertificate.keyUsage
        require(caKeyUsage == null || caKeyUsage.getOrNull(5) == true) {
            "pinned gateway certificate cannot sign certificates"
        }
        val configuredFingerprint = configuration.gatewayCaFingerprintSha256
            .filterNot(Char::isWhitespace)
            .lowercase()
        if (configuredFingerprint.isNotBlank()) {
            require(configuredFingerprint.matches(Regex("[0-9a-f]{64}"))) {
                "gateway CA fingerprint must be SHA-256"
            }
            require(certificateFingerprint(gatewayCertificate) == configuredFingerprint) {
                "gateway CA fingerprint does not match the pinned certificate"
            }
        }
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("gateway-pinned-ca", gatewayCertificate)
        }
        val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(trustStore)
        }.trustManagers

        val keyManagers: Array<KeyManager>? = if (requireClientCertificate) {
            val chainPem = secureStore.deviceCertificateChain()
                ?: throw IllegalStateException("device certificate enrollment is required")
            val certificates = certificateFactory
                .generateCertificates(ByteArrayInputStream(chainPem.toByteArray(StandardCharsets.UTF_8)))
                .map { it as X509Certificate }
                .toTypedArray()
            require(certificates.isNotEmpty()) { "device certificate chain is empty" }
            certificates.forEach { it.checkValidity() }
            require(certificates.first().basicConstraints < 0) {
                "device certificate leaf must not be a CA"
            }
            for (index in 0 until certificates.lastIndex) {
                runCatching { certificates[index].verify(certificates[index + 1].publicKey) }
                    .getOrElse { throw IllegalArgumentException("device certificate chain is invalid") }
            }
            require(
                certificates.first().publicKey.encoded.contentEquals(
                    android.util.Base64.decode(identity.publicKeyBase64(), android.util.Base64.NO_WRAP),
                ),
            ) { "device certificate does not match the Keystore identity" }
            arrayOf(DeviceIdentityKeyManager(identity.privateKey(), certificates))
        } else {
            null
        }
        return SSLContext.getInstance("TLS").apply {
            init(keyManagers, trustManagers, null)
        }.socketFactory
    }

    private fun certificateFingerprint(certificate: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
            .joinToString("") { byte -> "%02x".format(byte) }

    /** Presents a gateway-issued chain for a non-exportable Keystore key. */
    private class DeviceIdentityKeyManager(
        private val privateKey: PrivateKey,
        private val certificateChain: Array<X509Certificate>,
    ) : X509ExtendedKeyManager() {
        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> = arrayOf(ALIAS)

        override fun chooseClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            socket: java.net.Socket?,
        ): String = ALIAS

        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null

        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            socket: java.net.Socket?,
        ): String? = null

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
            if (alias == ALIAS) certificateChain else null

        override fun getPrivateKey(alias: String?): PrivateKey? = if (alias == ALIAS) privateKey else null

        override fun chooseEngineClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): String = ALIAS

        override fun chooseEngineServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): String? = null

        companion object {
            private const val ALIAS = "riftweld-device-v2"
        }
    }
}
