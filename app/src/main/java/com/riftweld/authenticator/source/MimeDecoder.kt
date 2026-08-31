package com.riftweld.authenticator.source

import java.io.ByteArrayOutputStream
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Bounded MIME decoding for OTP mail.  This intentionally handles only text
 * entities and ignores attachments; it is not a general-purpose mail client.
 */
internal object MimeDecoder {
    private const val MAX_NESTING = 5
    private val encodedWord = Regex("=\\?([^?\\s]+)\\?([bBqQ])\\?([^?]*)\\?=")

    fun textBody(raw: String, maxChars: Int): String {
        if (raw.isBlank() || maxChars <= 0) return ""
        return decodeEntity(raw, maxChars, 0).take(maxChars).trim()
    }

    fun decodeHeader(value: String?): String? {
        val input = value?.trim().takeIf { !it.isNullOrBlank() } ?: return null
        val result = StringBuilder()
        var cursor = 0
        encodedWord.findAll(input).forEach { match ->
            result.append(input.substring(cursor, match.range.first))
            val charset = charset(match.groupValues[1])
            val bytes = when (match.groupValues[2].lowercase()) {
                "b" -> runCatching {
                    Base64.getDecoder().decode(match.groupValues[3])
                }.getOrNull()
                else -> decodeQuotedPrintable(match.groupValues[3].replace('_', ' '))
            }
            if (bytes != null) result.append(String(bytes, charset))
            cursor = match.range.last + 1
        }
        result.append(input.substring(cursor))
        return result.toString().trim().takeIf { it.isNotBlank() }
    }

    private fun decodeEntity(raw: String, maxChars: Int, depth: Int): String {
        if (depth > MAX_NESTING || raw.length.toLong() > maxChars.toLong() * 8L) return ""
        val separator = headerBodySeparator(raw) ?: return ""
        val headers = parseHeaders(raw.substring(0, separator.first))
        val content = raw.substring(separator.second)
        val disposition = headers["content-disposition"].orEmpty()
        if (disposition.startsWith("attachment", ignoreCase = true) ||
            Regex("(?i)(?:^|;)\\s*(?:filename|name)=").containsMatchIn(disposition)
        ) return ""

        val contentType = headers["content-type"].orEmpty()
        if (contentType.startsWith("multipart/", ignoreCase = true)) {
            val boundary = Regex("(?i)(?:^|;)\\s*boundary\\s*=\\s*\\\"?([^;\\\"\\r\\n]+)")
                    .find(contentType)?.groupValues?.getOrNull(1)
                ?: return ""
            return splitMultipart(content, boundary)
                .asSequence()
                .map { decodeEntity(it, maxChars, depth + 1) }
                .filter { it.isNotBlank() }
                .joinToString("\\n")
                .take(maxChars)
        }

        val mediaType = contentType.substringBefore(';').trim().lowercase()
        if (mediaType.isNotEmpty() && mediaType != "text/plain" && mediaType != "text/html") return ""
        val decoded = String(
            decodeTransfer(content, headers["content-transfer-encoding"]),
            charsetFromContentType(contentType),
        )
        return if (mediaType == "text/html") stripHtml(decoded) else decoded
    }

    private fun headerBodySeparator(raw: String): Pair<Int, Int>? {
        val crlf = raw.indexOf("\r\n\r\n")
        if (crlf >= 0) return crlf to crlf + 4
        val lf = raw.indexOf("\n\n")
        if (lf >= 0) return lf to lf + 2
        return null
    }

    private fun parseHeaders(value: String): Map<String, String> {
        val result = mutableMapOf<String, String>()
        var current: String? = null
        value.replace("\r\n", "\n").replace('\r', '\n').lines().forEach { line ->
            if (line.startsWith(' ') || line.startsWith('\t')) {
                current?.let { key -> result[key] = "${result[key].orEmpty()} ${line.trim()}" }
            } else {
                val separator = line.indexOf(':')
                if (separator > 0) {
                    current = line.substring(0, separator).trim().lowercase()
                    result[current!!] = line.substring(separator + 1).trim()
                }
            }
        }
        return result
    }

    private fun splitMultipart(content: String, boundary: String): List<String> {
        val delimiter = "--${boundary.trim().trim('"')}"
        val parts = mutableListOf<String>()
        var current: StringBuilder? = null
        content.replace("\r\n", "\n").replace('\r', '\n').lines().forEach { line ->
            when (line.trimEnd()) {
                delimiter -> {
                    current?.let { parts += it.toString() }
                    current = StringBuilder()
                }
                "$delimiter--" -> {
                    current?.let { parts += it.toString() }
                    current = null
                }
                else -> current?.append(line)?.append('\n')
            }
        }
        current?.let { parts += it.toString() }
        return parts
    }

    private fun decodeTransfer(value: String, encoding: String?): ByteArray = when (encoding
        ?.trim()?.lowercase()) {
        "base64" -> runCatching {
            Base64.getMimeDecoder().decode(value)
        }.getOrDefault(ByteArray(0))
        "quoted-printable" -> decodeQuotedPrintable(value)
        else -> value.toByteArray(StandardCharsets.UTF_8)
    }

    private fun decodeQuotedPrintable(value: String): ByteArray {
        val result = ByteArrayOutputStream()
        var index = 0
        while (index < value.length) {
            val character = value[index]
            if (character == '=' && index + 1 < value.length) {
                if (value[index + 1] == '\r' && index + 2 < value.length && value[index + 2] == '\n') {
                    index += 3
                    continue
                }
                if (value[index + 1] == '\n') {
                    index += 2
                    continue
                }
                if (index + 2 < value.length) {
                    val hex = value.substring(index + 1, index + 3).toIntOrNull(16)
                    if (hex != null) {
                        result.write(hex)
                        index += 3
                        continue
                    }
                }
            }
            result.write(character.toString().toByteArray(StandardCharsets.UTF_8))
            index++
        }
        return result.toByteArray()
    }

    private fun charsetFromContentType(value: String): Charset {
        val name = Regex("(?i)(?:^|;)\\s*charset\\s*=\\s*\\\"?([^;\\\"\\s]+)")
            .find(value)?.groupValues?.getOrNull(1)
        return charset(name)
    }

    private fun charset(name: String?): Charset = runCatching {
        if (name.isNullOrBlank()) StandardCharsets.UTF_8 else Charset.forName(name)
    }.getOrDefault(StandardCharsets.UTF_8)

    private fun stripHtml(value: String): String = value
        .replace(Regex("(?is)<script.*?</script>|<style.*?</style>"), " ")
        .replace(Regex("(?s)<[^>]+>"), " ")
        .replace("&nbsp;", " ", ignoreCase = true)
        .replace("&amp;", "&", ignoreCase = true)
        .replace("&lt;", "<", ignoreCase = true)
        .replace("&gt;", ">", ignoreCase = true)
        .replace(Regex("\\s+"), " ")
        .trim()
}
