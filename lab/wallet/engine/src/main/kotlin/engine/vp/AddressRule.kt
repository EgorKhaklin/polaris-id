// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import java.net.InetAddress
import java.net.URI
import java.net.URISyntaxException

/**
 * Policy address-rule: the engine connects to public addresses only. [fault] reads a URI before
 * any name is resolved; [isPublic] judges each address the name resolved to, at connect time.
 */
object AddressRule {
    enum class Fault { NOT_ABSOLUTE, NOT_HTTPS, ADDRESS }

    /** Why [value] is not an absolute https URI this engine connects to, or null. */
    fun fault(value: String, policy: Policy): Fault? {
        // RFC 3986 URIs are printable ASCII. java.net.URI also reads other characters.
        if (value.length > Bounds.URI_BYTES || value.any { it !in '!'..'~' }) return Fault.NOT_ABSOLUTE
        val uri = try {
            URI(value)
        } catch (_: URISyntaxException) {
            return Fault.NOT_ABSOLUTE
        }
        if (uri.scheme == null) return Fault.NOT_ABSOLUTE
        if (!uri.scheme.equals("https", ignoreCase = true)) return Fault.NOT_HTTPS
        if (uri.rawUserInfo != null || uri.rawFragment != null) return Fault.NOT_ABSOLUTE
        if (uri.port != -1 && uri.port !in 1..65535) return Fault.NOT_ABSOLUTE

        // URI.host can be null for alternate IPv4 spellings such as 0x7f.1. Check the
        // authority for numeric forms too. Only URI.host can establish a valid host.
        val host = (uri.host ?: uri.rawAuthority?.substringBefore(':')).orEmpty().removeSuffix(".")
        if (host.lowercase() in policy.labLocalHosts) return null
        if (host.equals("localhost", ignoreCase = true)) return Fault.ADDRESS
        val parts = host.split('.')
        if (host.startsWith('[') || (parts.size <= 4 && parts.all(numericPart::matches))) {
            val address = literal(host)
            if (address == null || !isPublic(address)) return Fault.ADDRESS
        }
        return if (uri.host == null) Fault.NOT_ABSOLUTE else null
    }

    private val numericPart = Regex("[0-9]+|0[xX][0-9a-fA-F]+")
    private val dottedQuad = Regex("(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?!$)|$)){4}")

    /** A dotted quad or a bracketed IPv6 address. Java reads both without a name lookup. */
    private fun literal(host: String): InetAddress? {
        if (!dottedQuad.matches(host) && !(host.startsWith('[') && host.endsWith(']') && '%' !in host)) return null
        return try {
            InetAddress.getByName(host)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * The IANA special-purpose blocks that are not globally reachable, the 6to4 blocks and
     * multicast. For IPv6 only 2000::/3 is global unicast, so everything outside it is refused.
     */
    private val notPublic4 = listOf(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
        "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "240.0.0.0/4",
    ).map(::Block)
    private val global6 = Block("2000::/3")
    private val notPublic6 = listOf("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20").map(::Block)

    fun isPublic(address: InetAddress): Boolean {
        val bytes = address.address
        if (bytes.size == 4) return notPublic4.none { bytes in it }
        return bytes in global6 && notPublic6.none { bytes in it }
    }

    private class Block(cidr: String) {
        private val base = InetAddress.getByName(cidr.substringBefore('/')).address
        private val bits = cidr.substringAfter('/').toInt()

        operator fun contains(address: ByteArray): Boolean = (0 until bits).all { bit ->
            val mask = 0x80 ushr (bit % 8)
            (address[bit / 8].toInt() and mask) == (base[bit / 8].toInt() and mask)
        }
    }
}
