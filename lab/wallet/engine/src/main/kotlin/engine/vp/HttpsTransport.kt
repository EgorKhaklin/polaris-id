// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/**
 * HTTP/1.1 over TLS, one exchange per connection. The name is resolved once, every address it
 * resolved to is checked, and the connection goes to a checked address with the certificate
 * checked against the name. No proxy is used, no redirect is followed, and the request carries
 * the caller's headers and no others. The arguments are for this class's tests.
 */
class HttpsTransport(
    private val sockets: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    private val limitMillis: Long = Bounds.EXCHANGE_MILLIS,
    private val admits: (InetAddress) -> Boolean = AddressRule::isPublic,
    private val resolve: (String) -> List<InetAddress> = { InetAddress.getAllByName(it).toList() },
) : Transport {
    override fun fetch(request: HttpRequest) = exchange("fetch", request, Bounds.FETCH_BODY_BYTES)
    override fun post(request: HttpRequest, plaintextSha256: String) = exchange("send", request, Bounds.REPLY_BODY_BYTES)

    /**
     * One limit covers the whole exchange, from the name lookup to the last byte: a socket timeout
     * would bound each read alone. Closing the socket ends the work, and nothing can be sent on it after.
     */
    private fun exchange(step: String, request: HttpRequest, maxBody: Int): HttpReply {
        // Without NO_PROXY a socket follows the JVM's SOCKS proxy properties.
        val socket = Socket(Proxy.NO_PROXY)
        val work = FutureTask { perform(step, request, maxBody, socket) }
        thread(isDaemon = true, name = "exchange") { work.run() }
        try {
            return work.get(limitMillis, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            throw timeout(step)
        } catch (e: ExecutionException) {
            throw when (val cause = e.cause) {
                is Refused -> cause
                is SocketTimeoutException -> timeout(step)
                is SSLException -> Refused("${step}_tls", "the server's TLS certificate or handshake was not accepted")
                is Exception -> Refused("${step}_failed", "the exchange with the server did not complete")
                else -> e
            }
        } finally {
            socket.close()
        }
    }

    private fun perform(step: String, request: HttpRequest, maxBody: Int, socket: Socket): HttpReply {
        val uri = URI(request.url)
        val port = if (uri.port == -1) 443 else uri.port
        val addresses = resolve(uri.host.removeSurrounding("[", "]"))
        if (!addresses.all(admits)) {
            throw Refused("${step}_address", "the server's name resolves outside public address space")
        }
        socket.connect(InetSocketAddress(addresses.first(), port), Bounds.CONNECT_MILLIS.toInt())
        (sockets.createSocket(socket, uri.host, port, true) as SSLSocket).use { tls ->
            tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            tls.startHandshake()
            tls.outputStream.write(encode(uri, request))
            tls.outputStream.flush()
            return Reader(step, tls.inputStream.buffered(), maxBody).reply()
        }
    }

    private fun encode(uri: URI, request: HttpRequest): ByteArray {
        val target = uri.rawPath.ifEmpty { "/" } + (uri.rawQuery?.let { "?$it" } ?: "")
        val head = buildString {
            append("${request.method} $target HTTP/1.1\r\n")
            for ((name, value) in request.headers) append("$name: $value\r\n")
            append("\r\n")
        }
        return head.encodeToByteArray() + request.body
    }

    private fun timeout(step: String) = Refused("${step}_timeout", "the server did not answer in time")

    /** One response, read within the size limits. */
    private class Reader(private val step: String, private val input: InputStream, private val maxBody: Int) {
        private var headBytes = 0

        fun reply(): HttpReply {
            val status = Regex("HTTP/1\\.[01] ([0-9]{3})(?: .*)?").matchEntire(line())?.groupValues?.get(1)?.toInt()
                ?: throw IOException()
            val headers = mutableListOf<Pair<String, String>>()
            while (true) {
                val line = line().ifEmpty { break }
                val colon = line.indexOf(':')
                if (colon < 1) throw IOException()
                headers += line.substring(0, colon) to line.substring(colon + 1).trim()
            }
            fun header(name: String) = headers.filter { it.first.equals(name, ignoreCase = true) }.map { it.second }
            val length = header("Content-Length").distinct()
            val coding = header("Transfer-Encoding")
            val body = when {
                coding.isNotEmpty() -> if (coding.singleOrNull().equals("chunked", ignoreCase = true)) chunked() else throw IOException()
                length.isNotEmpty() -> exactly(length(length.singleOrNull() ?: throw IOException()))
                else -> toEnd()
            }
            return HttpReply(status, headers, body)
        }

        private fun length(digits: String): Int {
            if (digits.isEmpty() || digits.any { it !in '0'..'9' }) throw IOException()
            return digits.toIntOrNull() ?: throw oversize()
        }

        /** One header or chunk line; the lines of a response share the header limit. */
        private fun line(): String {
            val line = ByteArrayOutputStream()
            while (true) {
                val byte = input.read()
                if (byte == -1) throw IOException()
                if (++headBytes > Bounds.FETCH_HEADER_BYTES) throw oversize()
                if (byte == '\n'.code) return line.toString(Charsets.ISO_8859_1).removeSuffix("\r")
                line.write(byte)
            }
        }

        private fun exactly(length: Int): ByteArray {
            if (length > maxBody) throw oversize()
            val body = input.readNBytes(length)
            if (body.size < length) throw IOException()
            return body
        }

        private fun chunked(): ByteArray {
            val body = ByteArrayOutputStream()
            while (true) {
                val size = line().substringBefore(';').trim().toIntOrNull(16)?.takeIf { it >= 0 } ?: throw IOException()
                if (size == 0) break
                if (size > maxBody - body.size()) throw oversize()
                body.write(exactly(size))
                if (line().isNotEmpty()) throw IOException()
            }
            while (line().isNotEmpty()) Unit
            return body.toByteArray()
        }

        private fun toEnd(): ByteArray {
            val body = input.readNBytes(maxBody + 1)
            if (body.size > maxBody) throw oversize()
            return body
        }

        private fun oversize() = Refused("${step}_oversize", "the server's reply is over the size limit")
    }
}
