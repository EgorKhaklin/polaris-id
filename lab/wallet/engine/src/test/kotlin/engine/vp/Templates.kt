// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.util.toBase64Url

// ---------------------------------------------------------------------- JSON for the fixtures

fun json(value: Any?): JsonElement = when (value) {
    null -> JsonNull
    is JsonElement -> value
    is String -> JsonPrimitive(value)
    is Number -> JsonPrimitive(value)
    is Boolean -> JsonPrimitive(value)
    is List<*> -> JsonArray(value.map(::json))
    is Map<*, *> -> JsonObject(value.entries.associate { (name, member) -> name as String to json(member) })
    else -> error("no JSON form for ${value::class}")
}

fun obj(vararg members: Pair<String, Any?>) = json(mapOf(*members)) as JsonObject
fun arr(vararg items: Any?) = json(listOf(*items)) as JsonArray

/** The element at [path]: names and indexes separated by a slash. */
fun JsonElement.at(path: String): JsonElement = path.split('/').fold(this) { element, step ->
    if (element is JsonArray) element[step.toInt()] else (element as JsonObject).getValue(step)
}

/** A copy with [value] at [path]. An index one past an array's end appends. */
fun JsonObject.with(path: String, value: Any?): JsonObject = edit(this, path.split('/')) { json(value) } as JsonObject

/** A copy without what stands at [path], which must be there. */
fun JsonObject.without(path: String): JsonObject {
    at(path)
    return edit(this, path.split('/')) { null } as JsonObject
}

private fun edit(element: JsonElement, path: List<String>, change: () -> JsonElement?): JsonElement {
    val step = path.first()
    fun next(child: JsonElement?) = if (path.size == 1) change() else edit(checkNotNull(child), path.drop(1), change)
    if (element is JsonArray) {
        val index = step.toInt()
        val value = next(element.getOrNull(index))
        return JsonArray(element.take(index) + listOfNotNull(value) + element.drop(index + 1))
    }
    val members = LinkedHashMap(element as JsonObject)
    when (val value = next(members[step])) {
        null -> members.remove(step)
        else -> members[step] = value
    }
    return JsonObject(members)
}

// ---------------------------------------------------------------------- the request templates

enum class W { W1, W2 }

const val PID_TYPE = "urn:eudi:pid:1"
const val IDENTITY_TYPE = "https://credentials.example/identity"
const val MDL_TYPE = "org.iso.18013.5.1.mDL"
const val MDL_NAMESPACE = "org.iso.18013.5.1"

/** A Request Object before it is signed, and the URL parameters that point to it. */
class Template(val header: JsonObject, val claims: JsonObject, val requestUri: String, val method: String?)

/**
 * Request Objects with the members two public verifiers send, written from their source code and
 * documents with values made for these tests. Nothing here is a recorded request.
 *
 * eudi: eudi-srv-verifier-endpoint v0.12.1, CreateJarNimbus.kt (header and claims),
 * RequestObject.kt (verifier_info), WalletApi.kt (paths) and the defaults its README names.
 * waltid: waltid-identity v1.3.2, VerificationSessionCreator.kt (header, claims, paths and
 * metadata defaults), Verifier2RequestUriPostHandler.kt (wallet_nonce), JwsAlgorithm.kt and the
 * language-tagged members of ClientMetadata.kt.
 */
object Templates {
    private const val ORIGIN = "https://$VERIFIER_HOST"
    private const val CLIENT = "set when the request is signed"

    private fun encryptionKey(kid: String) =
        JsonObject(ecJwk(Pki.encryption) + obj("use" to "enc", "alg" to "ECDH-ES", "kid" to kid))

    /** T-E-SD, T-E-MD and, with [method] "get", T-E-SD-GET. */
    fun eudi(w: W, method: String = "post"): Template {
        val id = "Zm9ydHktdHdvIG5vdGlvbmFsIGJ5dGVzIGZvciBhIHJlcXVlc3QgaWQ"
        val query = if (w == W.W1) {
            obj(
                "id" to "person", "format" to "dc+sd-jwt", "meta" to obj("vct_values" to arr(PID_TYPE)),
                "claims" to arr(obj("path" to arr("family_name")), obj("path" to arr("given_name"))),
            )
        } else {
            obj(
                "id" to "license", "format" to "mso_mdoc", "meta" to obj("doctype_value" to MDL_TYPE),
                "claims" to arr(
                    obj("path" to arr(MDL_NAMESPACE, "family_name")), obj("path" to arr(MDL_NAMESPACE, "given_name")),
                ),
            )
        }
        val registration = listOf(
            obj("typ" to "rc-wrp+jwt", "alg" to "ES256").toString(), obj("name" to "Registered Name").toString(), "signature",
        ).joinToString(".") { it.encodeToByteArray().toBase64Url() }
        return Template(
            header = obj("typ" to "oauth-authz-req+jwt", "iat" to T0.epochSecond, "alg" to "ES256"),
            claims = obj(
                "response_type" to "vp_token",
                "response_mode" to "direct_post.jwt",
                "client_id" to CLIENT,
                "state" to id,
                "iat" to T0.epochSecond,
                "aud" to "https://self-issued.me/v2",
                "nonce" to "notional-nonce-for-a-test",
                "client_metadata" to obj(
                    "jwks" to obj("keys" to arr(encryptionKey("9c1b7a52-6d0e-4f0a-8f38-51f1f7a3f0b4"))),
                    "encrypted_response_enc_values_supported" to arr("A128GCM", "A256GCM"),
                    "vp_formats_supported" to obj(
                        "dc+sd-jwt" to obj("sd-jwt_alg_values" to arr("ES256"), "kb-jwt_alg_values" to arr("ES256")),
                        "mso_mdoc" to obj(
                            "issuerauth_alg_values" to arr(-7, -35, -36), "deviceauth_alg_values" to arr(-7, -35, -36),
                        ),
                    ),
                ),
                "response_uri" to "$ORIGIN/wallet/direct_post/$id",
                "dcql_query" to obj("credentials" to arr(query)),
                "verifier_info" to arr(obj("format" to "registration_cert", "data" to registration)),
            ),
            requestUri = "$ORIGIN/wallet/request.jwt/$id",
            method = method,
        )
    }

    /** T-W-SD and T-W-MD: no claims in the query, and client metadata the profile does not name. */
    fun waltid(w: W): Template {
        val session = "5b0c8d1e-3f6a-4c57-9d2b-7e41a0c6f893"
        val algorithms = arr(
            "ES256", "ES384", "ES512", "ES256K", "Ed25519", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        )
        val query = if (w == W.W1) {
            obj("id" to "pid", "format" to "dc+sd-jwt", "meta" to obj("vct_values" to arr(IDENTITY_TYPE)))
        } else {
            obj("id" to "mdl", "format" to "mso_mdoc", "meta" to obj("doctype_value" to MDL_TYPE))
        }
        return Template(
            header = obj("alg" to "ES256", "typ" to "oauth-authz-req+jwt", "kid" to "request-signing-key"),
            claims = obj(
                "response_type" to "vp_token",
                "client_id" to CLIENT,
                "state" to "2f1c9a70-8a5e-4be4-b1b5-0d7e6a94c3d1",
                "response_mode" to "direct_post.jwt",
                "nonce" to "e83d5b16-90a7-4d2f-a6c8-14b7f2d95e03",
                "response_uri" to "$ORIGIN/sessions/$session/response",
                "dcql_query" to obj("credentials" to arr(query)),
                "client_metadata" to obj(
                    "jwks" to obj("keys" to arr(encryptionKey("response-encryption-$session"))),
                    "vp_formats_supported" to obj(
                        "jwt_vc_json" to obj("alg_values" to algorithms),
                        "dc+sd-jwt" to obj("sd-jwt_alg_values" to algorithms, "kb-jwt_alg_values" to algorithms),
                        "mso_mdoc" to obj(
                            "issuerauth_alg_values" to arr(-7, -9, -50), "deviceauth_alg_values" to arr(-7, -9, -8, -50),
                        ),
                    ),
                    "encrypted_response_enc_values_supported" to arr("A128GCM", "A256GCM"),
                    "client_name" to "Name From Metadata",
                    "logo_uri" to "https://logo.test.example/logo.png",
                    "tos_uri" to "https://pages.test.example/terms",
                    "policy_uri" to "https://pages.test.example/privacy",
                    "client_uri" to "https://pages.test.example",
                    "client_name#fr-FR" to "Nom Des M\u00e9tadonn\u00e9es",
                    "logo_uri#fr-FR" to "https://logo.test.example/logo-fr.png",
                ),
                "iss" to CLIENT,
                "aud" to "https://self-issued.me/v2",
                "iat" to T0.epochSecond,
            ),
            requestUri = "$ORIGIN/sessions/$session/request",
            method = "post",
        )
    }
}
