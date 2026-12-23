// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

class StrictJsonException(val reason: String) : IllegalArgumentException(reason)

/** RFC 8259 JSON with unique object names, Unicode scalar values and caller-supplied limits. */
object StrictJson {
    fun parse(text: String, maxBytes: Int, maxDepth: Int = 32): JsonElement {
        if (text.length > maxBytes || text.encodeToByteArray().size > maxBytes) {
            throw StrictJsonException("too_large")
        }
        return Reader(text, maxDepth).read()
    }

    private val literal = Regex("""true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?""")

    private class Reader(private val text: String, private val maxDepth: Int) {
        private var pos = 0

        fun read(): JsonElement {
            val result = value(0)
            whitespace()
            if (pos != text.length) syntax()
            return result
        }

        // Keep nesting off the JVM call stack even when the caller raises the depth limit.
        private val value = DeepRecursiveFunction<Int, JsonElement> { depth ->
            whitespace()
            when (text.getOrNull(pos)) {
                '{' -> {
                    if (depth >= maxDepth) throw StrictJsonException("too_deep")
                    pos++
                    val fields = linkedMapOf<String, JsonElement>()
                    if (!consume('}')) {
                        do {
                            val name = string()
                            if (name in fields) throw StrictJsonException("duplicate_member")
                            if (!consume(':')) syntax()
                            fields[name] = callRecursive(depth + 1)
                        } while (consume(','))
                        if (!consume('}')) syntax()
                    }
                    JsonObject(fields)
                }
                '[' -> {
                    if (depth >= maxDepth) throw StrictJsonException("too_deep")
                    pos++
                    val items = mutableListOf<JsonElement>()
                    if (!consume(']')) {
                        do {
                            items.add(callRecursive(depth + 1))
                        } while (consume(','))
                        if (!consume(']')) syntax()
                    }
                    JsonArray(items)
                }
                '"' -> JsonPrimitive(string())
                else -> {
                    val token = literal.matchAt(text, pos)?.value ?: syntax()
                    pos += token.length
                    // Keep the number's original spelling and precision.
                    Json.parseToJsonElement(token)
                }
            }
        }

        private fun string(): String {
            if (!consume('"')) syntax()
            return buildString {
                while (true) {
                    val c = next()
                    when {
                        c == '"' -> break
                        c == '\\' -> appendEscape()
                        c < ' ' || c.isLowSurrogate() -> syntax()
                        c.isHighSurrogate() -> {
                            append(c)
                            append(next().takeIf { it.isLowSurrogate() } ?: syntax())
                        }
                        else -> append(c)
                    }
                }
            }
        }

        private fun StringBuilder.appendEscape() {
            when (val c = next()) {
                '"', '\\', '/' -> append(c)
                'b' -> append('\b')
                'f' -> append('\u000c')
                'n' -> append('\n')
                'r' -> append('\r')
                't' -> append('\t')
                'u' -> {
                    val first = hexChar()
                    if (first.isLowSurrogate()) syntax()
                    append(first)
                    if (first.isHighSurrogate()) {
                        if (next() != '\\' || next() != 'u') syntax()
                        append(hexChar().takeIf { it.isLowSurrogate() } ?: syntax())
                    }
                }
                else -> syntax()
            }
        }

        private fun hexChar(): Char {
            var code = 0
            repeat(4) {
                val c = next()
                if (c !in '0'..'9' && c !in 'a'..'f' && c !in 'A'..'F') syntax()
                code = code * 16 + c.digitToInt(16)
            }
            return code.toChar()
        }

        private fun next(): Char = text.getOrNull(pos++) ?: syntax()

        private fun consume(c: Char): Boolean {
            whitespace()
            if (text.getOrNull(pos) != c) return false
            pos++
            return true
        }

        private fun whitespace() {
            while (pos < text.length && text[pos] in " \t\r\n") pos++
        }

        private fun syntax(): Nothing = throw StrictJsonException("syntax")
    }
}
