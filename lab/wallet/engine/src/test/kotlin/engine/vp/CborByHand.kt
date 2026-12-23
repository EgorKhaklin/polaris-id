// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

/** CBOR written by hand, in forms no writer would give. */
abstract class CborByHand {
    protected fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
    protected fun join(parts: List<ByteArray>) = parts.fold(ByteArray(0), ByteArray::plus)
    protected val end = bytes(0xff)

    /** The head of an item; [wide] writes its number in two bytes whatever its size. */
    protected fun head(major: Int, n: Int, wide: Boolean = false) = when {
        wide || n > 255 -> bytes(major shl 5 or 25, n shr 8, n)
        n > 23 -> bytes(major shl 5 or 24, n)
        else -> bytes(major shl 5 or n)
    }

    protected fun text(value: String, wide: Boolean = false) = head(3, value.encodeToByteArray().size, wide) + value.encodeToByteArray()
    protected fun binary(value: ByteArray, wide: Boolean = false) = head(2, value.size, wide) + value
    protected fun array(vararg items: ByteArray) = head(4, items.size) + join(items.asList())
    protected fun openArray(vararg items: ByteArray) = bytes(0x9f) + join(items.asList()) + end
    protected fun map(vararg members: Pair<ByteArray, ByteArray>, wide: Boolean = false) =
        head(5, members.size, wide) + join(members.map { it.first + it.second })
    protected fun openMap(vararg members: Pair<ByteArray, ByteArray>) = bytes(0xbf) + join(members.map { it.first + it.second }) + end
    protected fun embedded(value: ByteArray, wide: Boolean = false) = bytes(0xd8, 24) + binary(value, wide)
}
