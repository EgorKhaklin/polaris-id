// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.EcPublicKey
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.util.fromBase64Url
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPair
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.assertEquals

// The library's own verifiers. The engine builds and inspects an answer without them, so they are
// code we did not write reading bytes we made.

private val technical = setOf("vct", "iss", "iat", "exp", "cnf", "_sd", "_sd_alg")

/** The values the library's SD-JWT verifier returns for the answer [text], the technical claims left out. */
fun readSdJwt(text: String, nonce: String = NONCE, audience: String = CLIENT_ID): List<JsonElement> = runBlocking {
    val claims = SdJwtKb.fromCompactSerialization(text).verify(
        EcPublicKey.fromJwk(ecJwk(Pki.sdJwtSigner.keys)), { it == nonce }, { it == audience }, { it.epochSeconds == T0.epochSecond },
    )
    claims.filterKeys { it !in technical }.values.toList()
}

/** The elements the library's DeviceResponse verifier returns, by name. */
fun readMdoc(bytes: ByteArray, transcript: DataItem = sessionTranscript()): Map<String, JsonElement> = runBlocking {
    val response = DeviceResponse.fromDataItem(Cbor.decode(bytes))
    response.verify(transcript, atTime = kotlin.time.Instant.fromEpochSeconds(T0.epochSecond))
    val names = response.documents.single().issuerNamespaces.data
    assertEquals(if (names.isEmpty()) emptySet() else setOf(MDL_NAMESPACE), names.keys)
    names[MDL_NAMESPACE].orEmpty().mapValues { it.value.dataElementValue.toJson() }
}

/** The header of a compact JWE. */
fun jweHeader(jwe: String) = Json.parseToJsonElement(jwe.substringBefore('.').fromBase64Url().decodeToString()) as JsonObject

/** Opens a compact JWE sealed with ECDH-ES, by RFC 7518 sections 4.6.2 and 5.3 and the JDK's ciphers. */
fun openJwe(jwe: String, keys: KeyPair): String {
    val parts = jwe.split('.')
    val header = jweHeader(jwe)
    val epk = header.getValue("epk")
    val (x, y) = listOf("x", "y").map { BigInteger(1, epk.at(it).text()!!.fromBase64Url()) }
    val sender = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), (keys.public as ECPublicKey).params))
    val shared = KeyAgreement.getInstance("ECDH").run {
        init(keys.private)
        doPhase(sender, true)
        generateSecret()
    }
    fun number(value: Int) = ByteBuffer.allocate(4).putInt(value).array()
    val enc = header["enc"].text()!!
    val bits = mapOf("A128GCM" to 128, "A256GCM" to 256).getValue(enc)
    val parties = listOf("apu", "apv").map { header[it].text().orEmpty().fromBase64Url() }
    val info = (listOf(enc.encodeToByteArray()) + parties).fold(ByteArray(0)) { all, one -> all + number(one.size) + one } + number(bits)
    val key = SecretKeySpec(sha256(number(1) + shared + info).copyOf(bits / 8), "AES")
    return Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, parts[2].fromBase64Url()))
        updateAAD(parts[0].encodeToByteArray())
        doFinal(parts[3].fromBase64Url() + parts[4].fromBase64Url()).decodeToString()
    }
}
