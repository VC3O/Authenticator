package com.riftweld.authenticator.network

import android.util.Base64
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class DeviceWebSocket(
    private val endpoint: String,
    private val headers: Map<String, String>,
    private val sslSocketFactory: SSLSocketFactory,
    private val onText: (String) -> Unit,
    private val onOpen: (DeviceWebSocket) -> Unit = {},
    private val onClosed: (Throwable?) -> Unit,
) {
    @Volatile private var running = false
    @Volatile private var intentionallyClosed = false
    private var socket: Socket? = null
    private var output: OutputStream? = null
    private var heartbeatThread: Thread? = null
    @Volatile private var lastPongNanos = 0L

    fun start() {
        Thread({ runConnection() }, "riftweld-device-ws").apply {
            isDaemon = true
            start()
        }
    }

    fun close() {
        intentionallyClosed = true
        running = false
        heartbeatThread?.interrupt()
        try { socket?.close() } catch (_: Exception) { }
    }

    /** Send a metadata-only JSON envelope after the authenticated stream opens. */
    fun sendText(text: String) {
        check(running) { "websocket is not open" }
        val payload = text.toByteArray(StandardCharsets.UTF_8)
        require(payload.size <= MAX_FRAME_BYTES) { "websocket text envelope is too large" }
        sendFrame(0x1, payload)
    }

    private fun runConnection() {
        var failure: Throwable? = null
        try {
            if (intentionallyClosed) return
            val uri = URI(endpoint)
            require(
                uri.scheme.equals("wss", ignoreCase = true) &&
                    uri.host.isNotBlank() &&
                    uri.userInfo == null &&
                    uri.rawFragment == null,
            ) { "device stream must use a clean WSS URI" }
            val secure = uri.scheme.equals("wss", ignoreCase = true)
            val port = if (uri.port > 0) uri.port else if (secure) 443 else 80
            val connection = if (secure) {
                (sslSocketFactory.createSocket() as SSLSocket).also {
                    socket = it
                    if (intentionallyClosed) {
                        it.close()
                        return
                    }
                }.apply {
                    connect(InetSocketAddress(uri.host, port), 5_000)
                    sslParameters = sslParameters.apply {
                        endpointIdentificationAlgorithm = "HTTPS"
                    }
                    startHandshake()
                }
            } else {
                Socket().also {
                    socket = it
                    if (intentionallyClosed) {
                        it.close()
                        return
                    }
                    it.connect(InetSocketAddress(uri.host, port), 5_000)
                }
            }
            if (intentionallyClosed) {
                connection.close()
                return
            }
            // HTTP heartbeats provide liveness.  A read timeout here would
            // tear down a healthy, quiet WSS stream every 30 seconds.
            connection.soTimeout = 0
            socket = connection
            val input = connection.getInputStream()
            output = connection.getOutputStream()
            val key = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val handshakeKey = Base64.encodeToString(key, Base64.NO_WRAP)
            val path = buildString {
                append(uri.rawPath.ifBlank { "/" })
                uri.rawQuery?.let { append('?').append(it) }
            }
            val request = buildString {
                append("GET $path HTTP/1.1\r\n")
                append("Host: ${uri.host}:$port\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: $handshakeKey\r\n")
                append("Sec-WebSocket-Version: 13\r\n")
                headers.forEach { (name, value) ->
                    require(name.matches(Regex("[A-Za-z0-9-]{1,64}"))) { "invalid websocket header name" }
                    require(!value.contains('\r') && !value.contains('\n')) { "invalid websocket header value" }
                    append("$name: $value\r\n")
                }
                append("\r\n")
            }
            output?.write(request.toByteArray(StandardCharsets.US_ASCII))
            output?.flush()
            val responseHeaders = readHeaders(input)
            val statusLine = responseHeaders.lineSequence().firstOrNull().orEmpty()
            val statusParts = statusLine.split(' ', limit = 3)
            if (statusParts.size < 2 ||
                statusParts[0] !in setOf("HTTP/1.1", "HTTP/1.0") ||
                statusParts[1] != "101"
            ) {
                throw IllegalStateException("websocket handshake rejected")
            }
            val upgrade = headerValues(responseHeaders, "upgrade")
            val connectionHeaders = headerValues(responseHeaders, "connection")
            if (upgrade.size != 1 || !upgrade.single().equals("websocket", ignoreCase = true) ||
                connectionHeaders.none { value ->
                    value.split(',').any { it.trim().equals("upgrade", ignoreCase = true) }
                }
            ) throw IllegalStateException("websocket upgrade headers are invalid")
            val accepts = headerValues(responseHeaders, "sec-websocket-accept")
            if (accepts.size != 1) throw IllegalStateException("websocket accept header is invalid")
            val receivedAccept = accepts.single()
            val expectedAccept = Base64.encodeToString(
                java.security.MessageDigest.getInstance("SHA-1").digest(
                    (handshakeKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(StandardCharsets.US_ASCII),
                ),
                Base64.NO_WRAP,
            )
            if (receivedAccept != expectedAccept) {
                throw IllegalStateException("websocket handshake key mismatch")
            }
            if (intentionallyClosed) return
            running = true
            lastPongNanos = System.nanoTime()
            if (intentionallyClosed) {
                running = false
                return
            }
            onOpen(this)
            startHeartbeat()
            while (running) readFrame(input)
        } catch (error: Throwable) {
            failure = error
        } finally {
            running = false
            heartbeatThread?.interrupt()
            try { socket?.close() } catch (_: Exception) { }
            if (!intentionallyClosed) onClosed(failure)
        }
    }

    private fun startHeartbeat() {
        heartbeatThread = Thread({
            try {
                while (running) {
                    Thread.sleep(20_000)
                    if (System.nanoTime() - lastPongNanos > 60_000_000_000L) {
                        throw IllegalStateException("websocket heartbeat timed out")
                    }
                    if (running) sendFrame(0x9, ByteArray(0))
                }
            } catch (_: InterruptedException) {
                // Closing the stream interrupts the liveness thread.
            } catch (_: Exception) {
                try { socket?.close() } catch (_: Exception) { }
            }
        }, "riftweld-device-ws-heartbeat").apply {
            isDaemon = true
            start()
        }
    }

    private fun readHeaders(input: InputStream): String {
        val result = StringBuilder()
        var previous = ""
        while (true) {
            val current = input.read()
            if (current < 0) throw IllegalStateException("websocket closed during handshake")
            result.append(current.toChar())
            if (result.length > 16 * 1024) throw IllegalStateException("websocket headers too large")
            previous = (previous + current.toChar()).takeLast(4)
            if (previous == "\r\n\r\n") return result.toString()
        }
    }

    private fun headerValues(raw: String, name: String): List<String> = raw.lineSequence()
        .drop(1)
        .mapNotNull { line ->
            val separator = line.indexOf(':')
            if (separator <= 0 || line.substring(0, separator).trim().equals(name, ignoreCase = true).not()) {
                null
            } else {
                line.substring(separator + 1).trim()
            }
        }
        .toList()

    private fun readFrame(input: InputStream) {
        val first = input.read()
        if (first < 0) {
            running = false
            return
        }
        val second = input.read()
        if (second < 0) {
            running = false
            return
        }
        if ((first and 0x70) != 0) throw IllegalStateException("websocket extensions are unsupported")
        if ((first and 0x80) == 0) throw IllegalStateException("fragmented websocket frames are unsupported")
        val opcode = first and 0x0F
        if ((second and 0x80) != 0) throw IllegalStateException("masked server websocket frame")
        var length = (second and 0x7F).toLong()
        if (length == 126L) length = (readUnsigned(input).toLong() shl 8) or readUnsigned(input).toLong()
        if (length == 127L) {
            length = 0L
            repeat(8) {
                val next = readUnsigned(input).toLong()
                if (length > (Long.MAX_VALUE - next) / 256L) {
                    throw IllegalStateException("websocket frame length overflow")
                }
                length = (length shl 8) or next
            }
        }
        if (opcode !in setOf(0x1, 0x8, 0x9, 0xA)) throw IllegalStateException("unsupported websocket opcode")
        if (opcode >= 0x8 && length > 125L) throw IllegalStateException("websocket control frame is too large")
        if (length > MAX_FRAME_BYTES) throw IllegalStateException("websocket frame too large")
        val payload = ByteArray(length.toInt()).also { readExactly(input, it) }
        when (opcode) {
            0x1 -> onText(validUtf8(payload))
            0x8 -> {
                validateClosePayload(payload)
                sendFrame(0x8, payload)
                running = false
            }
            0x9 -> sendFrame(0xA, payload)
            0xA -> lastPongNanos = System.nanoTime()
        }
    }

    private fun validUtf8(payload: ByteArray): String = runCatching {
        StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(payload))
            .toString()
    }.getOrElse { throw IllegalStateException("invalid websocket text payload") }

    private fun validateClosePayload(payload: ByteArray) {
        if (payload.size == 1) throw IllegalStateException("invalid websocket close payload")
        if (payload.size < 2) return
        val code = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
        if (code !in setOf(1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011) &&
            code !in 3000..4999
        ) throw IllegalStateException("invalid websocket close code")
        if (payload.size > 2) validUtf8(payload.copyOfRange(2, payload.size))
    }

    private fun readUnsigned(input: InputStream): Int {
        val value = input.read()
        if (value < 0) throw IllegalStateException("websocket closed during frame")
        return value
    }

    private fun sendFrame(opcode: Int, payload: ByteArray) {
        val stream = output ?: return
        require(opcode in setOf(0x1, 0x8, 0x9, 0xA)) { "unsupported websocket opcode" }
        if (opcode >= 0x8) require(payload.size <= 125) { "websocket control frame is too large" }
        val mask = ByteArray(4).also { SecureRandom().nextBytes(it) }
        val encodedLength = when {
            payload.size < 126 -> byteArrayOf((0x80 or payload.size).toByte())
            payload.size <= 65535 -> byteArrayOf(0xFE.toByte(), (payload.size shr 8).toByte(), payload.size.toByte())
            else -> throw IllegalArgumentException("websocket frame too large")
        }
        val frame = ByteArrayOutputStream()
        frame.write(0x80 or opcode)
        frame.write(encodedLength)
        frame.write(mask)
        payload.forEachIndexed { index, value -> frame.write(value.toInt() xor mask[index % 4].toInt()) }
        synchronized(stream) {
            stream.write(frame.toByteArray())
            stream.flush()
        }
    }

    private fun readExactly(input: InputStream, target: ByteArray) {
        var offset = 0
        while (offset < target.size) {
            val count = input.read(target, offset, target.size - offset)
            if (count < 0) throw IllegalStateException("websocket closed during frame")
            offset += count
        }
    }

    companion object {
        private const val MAX_FRAME_BYTES = 64 * 1024L
    }
}
