package com.riftweld.authenticator.source

import android.content.Context
import com.riftweld.authenticator.model.LocalMailboxConnection
import com.riftweld.authenticator.model.SourceCursor
import com.riftweld.authenticator.security.SecureStore
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.time.Instant
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.util.Locale
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class ImapMessage(
    val connectionId: String,
    val uid: String,
    val uidValidity: String,
    val receivedAt: Instant,
    val headerDate: Instant?,
    val body: String,
    val sender: String?,
    val recipient: String?,
    val deliveredTo: String?,
    val originalRecipient: String?,
    val recipientAddresses: List<String> = emptyList(),
    val subject: String?,
    val sourceCursor: SourceCursor,
) {
    /** UIDVALIDITY+UID is the mailbox provider identity for this message. */
    val providerMessageId: String get() = "$uidValidity:$uid"
    val sourceEventId: String get() = "imap-$connectionId-$uidValidity-$uid"
}

/** Small bounded IMAP source with IDLE plus polling recovery. */
class ImapMailboxSource(
    context: Context,
    private val connection: LocalMailboxConnection,
    private val secureStore: SecureStore = SecureStore(context),
    private val eventDatabase: LocalEventDatabase,
) {
    private val cursorKey = "imap_cursor:${connection.connectionId}"

    fun pollUnseen(): List<ImapMessage> = withSession(useIdle = false)

    fun waitForIdle(): List<ImapMessage> = withSession(useIdle = true)

    fun markProcessed(message: ImapMessage) {
        val prior = persistedCursor()
        val priorParts = prior?.split(":", limit = 2)
        val priorUid = priorParts?.getOrNull(1)?.toLongOrNull() ?: 0L
        val nextUid = message.uid.toLongOrNull() ?: return
        if (priorParts?.getOrNull(0) == message.uidValidity && nextUid <= priorUid) return
        eventDatabase.setState(cursorKey, "${message.uidValidity}:$nextUid")
    }

    private fun withSession(useIdle: Boolean): List<ImapMessage> {
        val password = secureStore.mailboxPassword(connection.connectionId) ?: return emptyList()
        require(connection.host.isNotBlank() && connection.username.isNotBlank()) {
            "IMAP connection is incomplete"
        }
        val socket = (SSLSocketFactory.getDefault().createSocket() as SSLSocket).apply {
            connect(InetSocketAddress(connection.host, connection.port), CONNECT_TIMEOUT_MS)
            sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            startHandshake()
            soTimeout = if (useIdle) IDLE_TIMEOUT_MS else READ_TIMEOUT_MS
        }
        return socket.use { rawSocket ->
            val reader = BufferedReader(InputStreamReader(rawSocket.inputStream, Charsets.UTF_8))
            val writer = BufferedWriter(OutputStreamWriter(rawSocket.outputStream, Charsets.UTF_8))
            var tagNumber = 1
            fun nextTag(): String = "a${tagNumber++.toString().padStart(4, '0')}"

            readUntilTagged(reader, null)
            command(writer, reader, "${nextTag()} LOGIN ${quote(connection.username)} ${quote(password)}")
            val selected = command(writer, reader, "${nextTag()} SELECT ${quote(connection.mailbox)}")
            val uidValidity = Regex("(?i)UIDVALIDITY\\s+(\\d+)").find(selected)?.groupValues?.get(1)
                ?: throw IllegalStateException("IMAP UIDVALIDITY is unavailable")
            if (useIdle) idleOnce(reader, writer, nextTag())
            val cursorParts = persistedCursor()?.split(":", limit = 2)
            val cursorValidity = cursorParts?.getOrNull(0)
            val cursorUid = cursorParts?.getOrNull(1)?.toLongOrNull()
            if (cursorValidity != uidValidity || cursorUid == null) {
                // A missing cursor or a UIDVALIDITY change makes the old UID
                // namespace unusable. Establish a new high-water mark and
                // never treat existing unread mail as a fresh OTP.
                val highWater = searchUids(command(writer, reader, "${nextTag()} UID SEARCH ALL"))
                    .maxOrNull() ?: 0L
                eventDatabase.setState(cursorKey, "$uidValidity:$highWater")
                runCatching { command(writer, reader, "${nextTag()} LOGOUT") }
                return@use emptyList()
            }
            val nextUid = cursorUid.coerceAtMost(Long.MAX_VALUE - 1) + 1
            val searchCommand = "${nextTag()} UID SEARCH UID $nextUid:*"
            val search = command(writer, reader, searchCommand)
            val uids = searchUids(search).take(MAX_MESSAGES).map(Long::toString)
            val messages = uids.mapNotNull { uid ->
                val fetched = command(writer, reader, "${nextTag()} UID FETCH $uid (BODY.PEEK[] INTERNALDATE)")
                parseMessage(
                    connectionId = connection.connectionId,
                    uid = uid,
                    uidValidity = uidValidity,
                    response = fetched,
                )
            }
            runCatching { command(writer, reader, "${nextTag()} LOGOUT") }
            messages
        }
    }

    private fun persistedCursor(): String? {
        eventDatabase.state(cursorKey)?.let { return it }
        // Migrate the legacy encrypted-preference cursor without treating it
        // as a new message. The durable event database is authoritative from
        // this point onward.
        val legacy = secureStore.get(cursorKey) ?: return null
        eventDatabase.setState(cursorKey, legacy)
        secureStore.delete(cursorKey)
        return legacy
    }

    private fun command(writer: BufferedWriter, reader: BufferedReader, value: String): String {
        writer.write("$value\r\n")
        writer.flush()
        val tag = value.substringBefore(' ')
        val result = readUntilTagged(reader, tag)
        if (!Regex("(?m)^${Regex.escape(tag)} OK(?: |$)").containsMatchIn(result)) {
            throw IllegalStateException("IMAP command failed")
        }
        return result
    }

    private fun readUntilTagged(reader: BufferedReader, tag: String?): String {
        val result = StringBuilder()
        while (true) {
            val line = reader.readLine() ?: break
            result.append(line).append('\n')
            if (result.length > MAX_RESPONSE_CHARS) throw IllegalStateException("IMAP response is too large")
            if (tag != null && line.startsWith(tag)) break
            if (tag == null && line.startsWith("* OK")) break
        }
        return result.toString()
    }

    private fun idleOnce(reader: BufferedReader, writer: BufferedWriter, tag: String) {
        writer.write("$tag IDLE\r\n")
        writer.flush()
        val continuation = reader.readLine() ?: throw IllegalStateException("IMAP server closed during IDLE")
        if (!continuation.startsWith("+")) return
        try {
            reader.readLine()
        } catch (_: SocketTimeoutException) {
            // Quiet IDLE is expected; polling below remains authoritative.
        } finally {
            writer.write("DONE\r\n")
            writer.flush()
            readUntilTagged(reader, tag)
        }
    }

    private fun parseMessage(
        connectionId: String,
        uid: String,
        uidValidity: String,
        response: String,
    ): ImapMessage? {
        val raw = extractLiteral(response).takeIf { it.isNotBlank() } ?: return null
        if (raw.length > MAX_BODY_CHARS) return null
        val headers = parseHeaders(raw.substringBefore("\n\n").substringBefore("\r\n\r\n"))
        val body = MimeDecoder.textBody(raw, MAX_BODY_CHARS)
        if (body.isBlank()) return null
        val received = parseInternalDate(response) ?: Instant.now()
        val recipients = listOf(
            headers["to"],
            headers["cc"],
            headers["resent-to"],
            headers["delivered-to"],
            headers["envelope-to"],
            headers["x-envelope-to"],
            headers["x-original-to"],
            headers["x-forwarded-to"],
        ).flatMap(::addresses).distinctBy(String::lowercase)
        val delivered = listOf(headers["delivered-to"], headers["envelope-to"], headers["x-envelope-to"])
            .flatMap(::addresses).firstOrNull()
        val original = listOf(headers["x-original-to"], headers["x-forwarded-to"])
            .flatMap(::addresses).firstOrNull()
        val to = listOf(headers["to"], headers["resent-to"], headers["cc"])
            .flatMap(::addresses).firstOrNull()
        return ImapMessage(
            connectionId = connectionId,
            uid = uid,
            uidValidity = uidValidity,
            receivedAt = received,
            headerDate = headers["date"]?.let(::parseHeaderDate),
            body = body,
            sender = firstAddress(headers["from"]),
            recipient = to,
            deliveredTo = delivered,
            originalRecipient = original,
            recipientAddresses = recipients,
            subject = MimeDecoder.decodeHeader(headers["subject"]),
            sourceCursor = SourceCursor("imap", "$uidValidity:$uid", reliable = true),
        )
    }

    private fun searchUids(response: String): List<Long> =
        Regex("(?m)^\\* SEARCH(.*)$").find(response)?.groupValues?.get(1)
            ?.trim()?.split(Regex("\\s+"))
            ?.mapNotNull { it.toLongOrNull()?.takeIf { value -> value >= 1 } }
            .orEmpty()

    private fun parseHeaders(value: String): Map<String, String> {
        val result = mutableMapOf<String, String>()
        var current: String? = null
        value.replace("\r", "").lines().forEach { line ->
            if (line.startsWith(" ") || line.startsWith("\t")) {
                if (current != null) result[current!!] = "${result[current!!]} ${line.trim()}"
            } else {
                val separator = line.indexOf(':')
                if (separator > 0) {
                    current = line.substring(0, separator).lowercase()
                    result[current!!] = line.substring(separator + 1).trim()
                }
            }
        }
        return result
    }

    private fun extractLiteral(response: String): String {
        val marker = Regex("\\{(\\d+)\\}").find(response) ?: return ""
        val length = marker.groupValues[1].toIntOrNull()?.coerceAtMost(MAX_BODY_CHARS) ?: return ""
        val start = response.indexOf('\n', marker.range.last + 1)
        if (start < 0) return ""
        return response.substring(start + 1).take(length)
    }

    private fun parseInternalDate(response: String): Instant? {
        val value = Regex("(?i)INTERNALDATE\\s+\"([^\"]+)\"").find(response)?.groupValues?.get(1) ?: return null
        return runCatching {
            ZonedDateTime.parse(value, DateTimeFormatter.ofPattern("dd-MMM-yyyy HH:mm:ss Z", Locale.ENGLISH))
                .withZoneSameInstant(ZoneOffset.UTC).toInstant()
        }.getOrNull()
    }

    private fun parseHeaderDate(value: String): Instant? =
        runCatching { ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant() }.getOrNull()

    private fun firstAddress(value: String?): String? = value
        ?.let(::addresses)
        ?.firstOrNull()
        ?.trim()
        ?.takeIf { it.isNotBlank() }

    private fun addresses(value: String?): List<String> = value
        ?.let { Regex("(?i)([A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+)").findAll(it).map { match -> match.value }.toList() }
        .orEmpty()

    private fun quote(value: String): String {
        require(!value.contains('\r') && !value.contains('\n')) { "invalid IMAP value" }
        return "\"${value.replace("\\", "\\\\").replace("\"", "\\\"")}\""
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val READ_TIMEOUT_MS = 8_000
        private const val IDLE_TIMEOUT_MS = 10_000
        private const val MAX_RESPONSE_CHARS = 2 * 1024 * 1024
        private const val MAX_BODY_CHARS = 256 * 1024
        private const val MAX_MESSAGES = 50
    }
}
