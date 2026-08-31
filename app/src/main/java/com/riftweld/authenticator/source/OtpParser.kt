package com.riftweld.authenticator.source

import com.riftweld.authenticator.model.ParserProfile

enum class ParseStatus { MATCHED, NO_CODE, AMBIGUOUS }

data class ParseResult(
    val status: ParseStatus,
    val code: String? = null,
    val reason: String? = null,
)

/** Bounded, non-regex OTP extraction using the gateway-assigned parser profile. */
object OtpParser {
    private const val MAX_SOURCE_BODY_CHARS = 1_048_576
    private const val MAX_MARKER_CHARS = 256

    fun parse(body: String, parser: ParserProfile): ParseResult {
        if (body.length > MAX_SOURCE_BODY_CHARS) {
            return ParseResult(ParseStatus.NO_CODE, reason = "source body is too large")
        }
        if (parser.codeMinLength !in 4..8 ||
            parser.codeMaxLength !in 4..8 ||
            parser.codeMinLength > parser.codeMaxLength ||
            parser.requiredMarker?.length?.let { it > MAX_MARKER_CHARS } == true
        ) {
            return ParseResult(ParseStatus.NO_CODE, reason = "parser profile is invalid")
        }
        val marker = parser.requiredMarker
        if (marker != null && !body.contains(marker, ignoreCase = !parser.markerCaseSensitive)) {
            return ParseResult(ParseStatus.NO_CODE, reason = "required account marker is absent")
        }
        val candidates = boundedNumericRuns(body, parser.codeMinLength, parser.codeMaxLength).distinct()
        return when (candidates.size) {
            0 -> ParseResult(ParseStatus.NO_CODE, reason = "no OTP candidate")
            1 -> ParseResult(ParseStatus.MATCHED, candidates.single())
            else -> ParseResult(ParseStatus.AMBIGUOUS, reason = "multiple OTP candidates")
        }
    }

    private fun boundedNumericRuns(value: String, minLength: Int, maxLength: Int): List<String> {
        val result = mutableListOf<String>()
        var start = -1
        fun finish(end: Int) {
            if (start < 0) return
            val run = value.substring(start, end)
            if (run.length in minLength..maxLength) result += run
            start = -1
        }
        value.forEachIndexed { index, character ->
            if (character in '0'..'9') {
                if (start < 0) start = index
            } else {
                finish(index)
            }
        }
        finish(value.length)
        return result
    }
}
