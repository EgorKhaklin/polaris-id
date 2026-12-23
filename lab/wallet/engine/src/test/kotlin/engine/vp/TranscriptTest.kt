// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** Redirect handover and SessionTranscript, OpenID4VP 1.0 Appendix B.2.6.1. */
class TranscriptTest {
    private val clientId = "x509_san_dns:example.com"
    private val nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
    private val uri = "https://example.com/response"
    private val hex = HexFormat.of()
    private val thumbprint = hex.parseHex("4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047")

    // OpenID4VP 1.0 Appendix B.2.6.1 example. Split at CBOR item boundaries so each twin changes just one item.
    private val clientBytes = "7818783530395f73616e5f646e733a6578616d706c652e636f6d"
    private val nonceBytes = "782b6578633767426b786a7831726463397564527276654b7653734a4971383061766c58654c48684777717441"
    private val keyBytes = "58204283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047"
    private val uriBytes = "781c68747470733a2f2f6578616d706c652e636f6d2f726573706f6e7365"

    @Test
    fun handoverInfoMatchesVp() {
        assertContentEquals(
            hex.parseHex("84$clientBytes$nonceBytes$keyBytes$uriBytes"),
            Transcript.handoverInfoBytes(clientId, nonce, thumbprint, uri),
        )
    }

    @Test
    fun sessionTranscriptMatchesVp() {
        assertContentEquals(
            hex.parseHex(
                "83f6f682714f70656e494434565048616e646f7665725820" +
                    "048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
            ),
            Transcript.sessionTranscriptBytes(clientId, nonce, thumbprint, uri),
        )
    }

    @Test
    fun sessionTranscriptFromVpExampleJwk() {
        val digest = Thumbprint.ecP256(redirectExampleJwk)
        assertContentEquals(
            hex.parseHex(
                "83f6f682714f70656e494434565048616e646f7665725820" +
                    "048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
            ),
            Transcript.sessionTranscriptBytes(clientId, nonce, digest, uri),
        )
    }

    @Test
    fun bareClientIdHasItsOwnEncodingAndDigest() {
        assertContentEquals(
            hex.parseHex("846b6578616d706c652e636f6d$nonceBytes$keyBytes$uriBytes"),
            Transcript.handoverInfoBytes("example.com", nonce, thumbprint, uri),
        )
        assertContentEquals(
            hex.parseHex(
                "83f6f682714f70656e494434565048616e646f7665725820" +
                    "b65e9932de766aa9954e18615eabc32c0f8bb859134d8d7e3f29cdf45ce0c1cf"
            ),
            Transcript.sessionTranscriptBytes("example.com", nonce, thumbprint, uri),
        )
    }

    @Test
    fun absentThumbprintIsCborNull() {
        assertContentEquals(
            hex.parseHex("84$clientBytes$nonceBytes" + "f6$uriBytes"),
            Transcript.handoverInfoBytes(clientId, nonce, null, uri),
        )
    }

    @Test
    fun matchingClientAndNonceStillOccupyTwoPositions() {
        assertContentEquals(
            hex.parseHex("84$nonceBytes$nonceBytes$keyBytes$uriBytes"),
            Transcript.handoverInfoBytes(nonce, nonce, thumbprint, uri),
        )
    }

    @Test
    fun lengthHeadersUseTheShortestFormForUtf8ByteCounts() {
        for ((size, header) in listOf(
            0 to "60", 23 to "77", 24 to "7818", 255 to "78ff",
            256 to "790100", 65535 to "79ffff", 65536 to "7a00010000",
        )) {
            val bytes = Transcript.handoverInfoBytes("a".repeat(size), "", null, "")
            assertEquals("84$header", hex.formatHex(bytes, 0, 1 + header.length / 2))
            assertEquals(4 + header.length / 2 + size, bytes.size)
        }
        assertContentEquals(hex.parseHex("8462c3a960f660"), Transcript.handoverInfoBytes("é", "", null, ""))
    }
}
