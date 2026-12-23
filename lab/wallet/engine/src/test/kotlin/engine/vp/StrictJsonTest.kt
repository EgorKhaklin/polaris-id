// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class StrictJsonTest {
    private fun rejects(reason: String, text: String, bytes: Int = 4096, depth: Int = 32) {
        val error = assertFailsWith<StrictJsonException>(text) { StrictJson.parse(text, bytes, depth) }
        assertEquals(reason, error.reason, text)
    }

    @Test
    fun duplicateNamesAreLocalToEachObjectAndComparedAfterUnescaping() {
        for (text in listOf(
            """{"a":1,"a":2}""",
            """{"a":[{"b":null,"c":[],"\u0062":false}]}""",
            """[{"\ud83d\ude00":0,"😀":1}]""",
            """{"a\"b":1,"a\u0022b":2}""",
        )) rejects("duplicate_member", text)
        val siblings = """{"a":[{"a":1},{"\u0061":2}]}"""
        assertEquals(Json.parseToJsonElement(siblings), StrictJson.parse(siblings, 100))
    }

    @Test
    fun depthCountsBothKindsOfContainerIncludingEmptyOnes() {
        val atLimit = """{"a":[""".repeat(16) + "]}".repeat(16)
        assertEquals(Json.parseToJsonElement(atLimit), StrictJson.parse(atLimit, 256))
        val error = assertFailsWith<StrictJsonException> { StrictJson.parse("[$atLimit]", 256) }
        assertEquals("too_deep", error.reason)
        rejects("too_deep", """[{}]""", depth = 1)
        rejects("too_deep", "[]", depth = 0)
        assertEquals(Json.parseToJsonElement("0"), StrictJson.parse("0", 1, 0))
    }

    @Test
    fun sizeCountsUtf8BeforeUnescapingIncludingWhitespace() {
        for ((text, bytes) in listOf("\"é€😀\" " to 12, "\"\\u0061\"" to 8, "null" to 4)) {
            assertEquals(Json.parseToJsonElement(text), StrictJson.parse(text, bytes))
            rejects("too_large", text, bytes - 1)
        }
    }

    @Test
    fun malformedUnicodeIsSyntax() {
        for (text in listOf(
            """ "\ud800" """, """ "\udfff" """, """{"\ud800x":1}""",
            """["\udfff\ud800"]""", """ "\ud800\u0041" """, "\"\uD800\"", "\"\uDC00\"",
        )) rejects("syntax", text)
    }

    @Test
    fun onlyOneCompleteJsonValueWithJsonWhitespaceIsAccepted() {
        for (text in listOf(
            "", " ", "\uFEFF{}", "[]x", "1 2", "true\u00a0", "/*x*/null", "undefined", "True",
            "NaN", "Infinity", "01", "-01", ".1", "+1", "-", "1.", "1e", "1e+", "--3", "1x",
            "[,1]", "[1,]", "[1 2]", "[", "{", "{a:1}", """{"x":}""", """{"a":1,}""",
            """{"x" 1}""", "\"a\nb\"", "\"\u0000\"", "\"", "\"\\", """ "\x" """, """ "\u12g4" """,
        )) rejects("syntax", text)
    }

    @Test
    fun validDocumentsMatchKotlinxAcrossValuesAndContainers() {
        val values = listOf(
            "null", "true", "false", "-0", "-1.20E-03", "5e+20", "0.1", "1234567890123456789012345",
            "{}", "[]", """ "" """, """ "é€😀\u00e9\ud83d\ude00" """, """ "\"\\\/\b\f\n\r\t" """,
            """{"\u0061":[[],[1,2,{}]],"a\\b":null}""",
        )
        for (value in values) {
            for (text in listOf(value, " \t[$value, $value]\r\n", """{"a":$value,"b":[[$value]]}""")) {
                assertEquals(Json.parseToJsonElement(text), StrictJson.parse(text, text.encodeToByteArray().size), text)
            }
        }
    }
}
