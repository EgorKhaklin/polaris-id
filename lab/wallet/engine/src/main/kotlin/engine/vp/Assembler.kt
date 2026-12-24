// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.util.toBase64Url

/**
 * Builds the answer to a granted view: the text that will be encrypted. What the issuer wrote goes
 * out in the issuer's own bytes, never decoded and written again.
 */
object Assembler {
    /** What the device says about the holder: nothing. */
    val NO_DEVICE_NAMES: DataItem = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(buildCborMap { })))

    /** OpenID4VP 1.0 section 8.1: one presentation for each query, and the request's own state. */
    suspend fun envelope(spent: Spent, custody: Custody): String {
        val presentations = spent.consented.shares.mapIndexed { number, share ->
            val signature = custody.sign(spent, number)
            val text = if (share.format == Dcql.MDOC) deviceResponse(share, signature) else share.sdJwt() + signature.decodeToString()
            share.query to buildJsonArray { add(JsonPrimitive(text)) }
        }
        return buildJsonObject {
            put("vp_token", buildJsonObject { for ((query, presentation) in presentations) put(query, presentation) })
            spent.consented.state?.let { put("state", it) }
        }.toString()
    }

    /** DeviceResponse, ISO/IEC 18013-5 section 8.3.2.1.2.2, in the base64url OpenID4VP 1.0 Appendix B.2.5 asks for. */
    private fun deviceResponse(share: Share, deviceSignature: ByteArray): String = Cbor.encode(buildCborMap {
        put("version", "1.0")
        put("documents", buildCborArray {
            add(buildCborMap {
                put("docType", share.type)
                put("issuerSigned", buildCborMap {
                    if (share.pieces.isNotEmpty()) put("nameSpaces", namespaces(share.pieces))
                    put("issuerAuth", RawCbor(share.issuerPart))
                })
                put("deviceSigned", buildCborMap {
                    put("nameSpaces", NO_DEVICE_NAMES)
                    put("deviceAuth", buildCborMap { put("deviceSignature", RawCbor(deviceSignature)) })
                })
            })
        })
        put("status", 0L)
    }).toBase64Url()

    private fun namespaces(pieces: List<Piece>) = buildCborMap {
        for ((namespace, items) in pieces.groupBy { it.namespace!! }) {
            put(namespace, buildCborArray { for (item in items) add(RawCbor(item.bytes)) })
        }
    }
}
