package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.ParserProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OtpParserTest {
    @Test
    fun extractsOneBoundedNumericCode() {
        val result = OtpParser.parse(
            "Use verification code 123456 for the test",
            ParserProfile(),
        )

        assertEquals(ParseStatus.MATCHED, result.status)
        assertEquals("123456", result.code)
    }

    @Test
    fun refusesMultipleDistinctCodes() {
        val result = OtpParser.parse(
            "Codes 123456 and 654321 are present",
            ParserProfile(),
        )

        assertEquals(ParseStatus.AMBIGUOUS, result.status)
        assertNull(result.code)
    }

    @Test
    fun duplicateCodeOccurrencesRemainOneCandidate() {
        val result = OtpParser.parse(
            "Your code is 123456. Enter 123456 to continue.",
            ParserProfile(),
        )

        assertEquals(ParseStatus.MATCHED, result.status)
        assertEquals("123456", result.code)
    }

    @Test
    fun requiredMarkerScopesTheCodeToTheAssignedAccount() {
        val parser = ParserProfile(requiredMarker = "account-A")

        assertEquals(
            ParseStatus.NO_CODE,
            OtpParser.parse("Your code is 123456 for account-B", parser).status,
        )
        assertEquals(
            "123456",
            OtpParser.parse("Your code is 123456 for ACCOUNT-A", parser).code,
        )
    }

    @Test
    fun markerCanBeCaseSensitive() {
        val parser = ParserProfile(requiredMarker = "Account-A", markerCaseSensitive = true)

        assertEquals(ParseStatus.NO_CODE, OtpParser.parse("account-a 123456", parser).status)
        assertEquals(ParseStatus.MATCHED, OtpParser.parse("Account-A 123456", parser).status)
    }

    @Test
    fun refusesCodesOutsideAssignedBounds() {
        val parser = ParserProfile(codeMinLength = 6, codeMaxLength = 6)

        assertEquals(ParseStatus.NO_CODE, OtpParser.parse("Code 1234", parser).status)
        assertEquals(ParseStatus.NO_CODE, OtpParser.parse("Code 1234567", parser).status)
        assertEquals(ParseStatus.MATCHED, OtpParser.parse("Code 123456", parser).status)
    }

    @Test
    fun refusesNonNumericProviderMaterial() {
        assertEquals(
            ParseStatus.NO_CODE,
            OtpParser.parse("CODE: ABCD", ParserProfile()).status,
        )
    }

    @Test
    fun refusesOversizedSourceBody() {
        val result = OtpParser.parse(
            "x".repeat(1_048_577) + " 123456",
            ParserProfile(),
        )

        assertEquals(ParseStatus.NO_CODE, result.status)
    }
}
