package com.riftweld.authenticator.source

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MimeDecoderTest {
    @Test
    fun decodesBase64TextPart() {
        val encoded = Base64.getEncoder().encodeToString("Use 123456".toByteArray())
        val raw = """
            Content-Type: text/plain; charset=UTF-8
            Content-Transfer-Encoding: base64

            $encoded
        """.trimIndent()

        assertEquals("Use 123456", MimeDecoder.textBody(raw, 256))
    }

    @Test
    fun decodesQuotedPrintableHtmlAndRemovesMarkup() {
        val raw = """
            Content-Type: text/html; charset=UTF-8
            Content-Transfer-Encoding: quoted-printable

            <p>Your=20code=20is=20<b>654321</b></p>
        """.trimIndent()

        assertEquals("Your code is 654321", MimeDecoder.textBody(raw, 256))
    }

    @Test
    fun ignoresAttachmentsAndReadsNestedTextPart() {
        val raw = """
            Content-Type: multipart/mixed; boundary="otp-boundary"

            --otp-boundary
            Content-Type: text/plain

            Account-A code 246810
            --otp-boundary
            Content-Type: text/plain
            Content-Disposition: attachment; filename="secret.txt"

            135790
            --otp-boundary--
        """.trimIndent()

        val body = MimeDecoder.textBody(raw, 256)
        assertTrue(body.contains("246810"))
        assertTrue(!body.contains("135790"))
    }

    @Test
    fun decodesEncodedWordHeader() {
        val encoded = Base64.getEncoder().encodeToString("Verification".toByteArray())
        assertEquals("Verification", MimeDecoder.decodeHeader("=?UTF-8?B?$encoded?="))
    }
}
