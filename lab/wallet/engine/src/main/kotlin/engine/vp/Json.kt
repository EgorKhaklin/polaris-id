// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.util.toBase64Url
import java.security.MessageDigest

/** The value of a JSON string, or null for anything else. A number is never read as a string. */
internal fun JsonElement?.text(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content

/** The SHA-256 of [text] in UTF-8, base64url. */
internal fun sha256(text: String): String =
    MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray()).toBase64Url()

/** The session's ops: each has a name and exactly the members its row lists. */
internal object Ops {
    fun check(op: JsonObject, name: String, vararg members: String) {
        if (op["op"].text() != name) throw Refused("unexpected_op", "the session expects $name here")
        if ((op.keys - members.toSet() - "op").isNotEmpty()) {
            throw Refused("unknown_member", "$name carries a member it does not have")
        }
    }

    fun text(op: JsonObject, name: String, member: String): String = op[member].text() ?: throw malformed(name, member)

    fun malformed(name: String, member: String) = Refused("bad_op", "$name has no usable $member")
}
