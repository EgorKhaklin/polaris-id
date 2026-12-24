// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** What one credential gives to the answer. [told] and [technical] are what the view shows of it. */
class Share private constructor(
    val query: String,
    val credential: String,
    val format: String,
    val type: String,
    /** The holder signature's `alg`, as the format writes it. */
    val holderAlg: JsonPrimitive,
    val issuerPart: ByteArray,
    val pieces: List<Piece>,
    val told: List<Located>,
    val technical: Set<String>,
) {
    /** An SD-JWT's issuer part and disclosures, each with its tilde: what the holder's signature covers (RFC 9901 section 4.3.1). */
    fun sdJwt() = (listOf(issuerPart) + pieces.map { it.bytes }).joinToString("") { it.decodeToString() + "~" }

    companion object {
        fun of(match: Dcql.Match) = Share(
            match.query.id, match.credential.ref, match.credential.format, match.credential.type, match.holderAlg,
            match.credential.issuerPart, match.credential.pieces(match.asked), match.credential.told(match.asked),
            match.beside.technical.toSet(),
        )
    }
}

/**
 * What the holder is asked to agree to, made once together with the view. Whatever leaves after
 * the grant is built from this and from nothing else.
 */
class Consented private constructor(
    val view: JsonObject,
    val digest: String,
    val clientId: String,
    val nonce: String,
    val state: String?,
    val responseUri: String,
    val responseKey: ResponseKey.Chosen,
    val times: Times,
    val shares: List<Share>,
) {
    companion object {
        fun of(request: VerifiedRequest, matches: List<Dcql.Match>): Consented {
            val view = Consent.view(request, matches)
            return Consented(
                view, Consent.digest(view), request.clientId, request.nonce, request.state, request.responseUri,
                request.responseKey, request.times, matches.map(Share::of),
            )
        }
    }
}
