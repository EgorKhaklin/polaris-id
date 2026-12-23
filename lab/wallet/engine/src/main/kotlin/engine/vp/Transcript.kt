// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/** OpenID4VP redirect handover for an mdoc, OpenID4VP 1.0 Appendix B.2.6.1. */
object Transcript {
    fun handoverInfoBytes(
        clientId: String, nonce: String, jwkThumbprint: ByteArray?, responseUri: String,
    ): ByteArray = ByteArrayOutputStream().apply {
        write(0x84)
        text(clientId)
        text(nonce)
        if (jwkThumbprint == null) write(0xf6) else bytes(0x40, jwkThumbprint)
        text(responseUri)
    }.toByteArray()

    fun sessionTranscriptBytes(
        clientId: String, nonce: String, jwkThumbprint: ByteArray?, responseUri: String,
    ): ByteArray {
        val info = handoverInfoBytes(clientId, nonce, jwkThumbprint, responseUri)
        return ByteArrayOutputStream().apply {
            write(0x83)
            write(0xf6)
            write(0xf6)
            write(0x82)
            text("OpenID4VPHandover")
            bytes(0x40, MessageDigest.getInstance("SHA-256").digest(info))
        }.toByteArray()
    }

    private fun ByteArrayOutputStream.text(value: String) = bytes(0x60, value.encodeToByteArray())

    /** RFC 8949 section 4.2.1. Use the shortest definite length for a byte or text string. */
    private fun ByteArrayOutputStream.bytes(major: Int, value: ByteArray) {
        val size = value.size
        when {
            size < 24 -> write(major + size)
            size <= 0xff -> {
                write(major + 24)
                write(size)
            }
            size <= 0xffff -> {
                write(major + 25)
                write(size ushr 8)
                write(size)
            }
            else -> {
                write(major + 26)
                write(size ushr 24)
                write(size ushr 16)
                write(size ushr 8)
                write(size)
            }
        }
        write(value)
    }
}
