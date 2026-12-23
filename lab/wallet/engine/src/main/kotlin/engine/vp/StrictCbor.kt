// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr

/**
 * CBOR that is valid by RFC 8949 section 5.3.1: no map gives a name twice, and all text is UTF-8.
 * A name is an integer or text in one piece, so that two spellings of one name are found. How a
 * length is written is left to the writer.
 */
object StrictCbor {
    fun parse(bytes: ByteArray): DataItem {
        val item = Cbor.decode(bytes)
        Validity(bytes).item()
        return item
    }

    /** Walks the bytes of one item that has been decoded, so every length is known to fit. */
    private class Validity(private val bytes: ByteArray) {
        private var at = 0

        fun item() {
            val first = bytes[at++].toInt() and 0xff
            val short = first and 0x1f
            val open = short == 31
            val number = if (short < 24 || open) short.toLong() else following(1 shl (short - 24))
            when (first shr 5) {
                2 -> if (open) each(open, number) { item() } else at += number.toInt()
                3 -> if (open) each(open, number) { item() } else text(number.toInt())
                4 -> each(open, number) { item() }
                5 -> {
                    val names = mutableSetOf<DataItem>()
                    each(open, number) {
                        val from = at
                        item()
                        val name = Cbor.decode(bytes.copyOfRange(from, at))
                        require((name is Tstr || name is CborInt) && names.add(name))
                        item()
                    }
                }
                6 -> item()
            }
        }

        private fun following(size: Int): Long {
            var number = 0L
            repeat(size) { number = number shl 8 or (bytes[at++].toLong() and 0xff) }
            return number
        }

        private fun text(size: Int) {
            bytes.decodeToString(at, at + size, throwOnInvalidSequence = true)
            at += size
        }

        /** An item of open length ends with the byte ff. */
        private inline fun each(open: Boolean, count: Long, read: () -> Unit) {
            if (!open) return (0 until count).forEach { _ -> read() }
            while (bytes[at] != 0xff.toByte()) read()
            at++
        }
    }
}
