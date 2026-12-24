// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.UnknownHostException
import java.security.KeyStore
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The engine's own HTTPS client against a TLS server on this machine. Every name is resolved by the test. */
class HttpsTransportTest {
    private val loopback = InetAddress.getByName("127.0.0.1")
    private val host = "server.test.example"
    private val authority = Party("CN=Test TLS CA")
    private val authorityCertificate = certificate(authority, authority, 20) { authority() }
    private val identity = Party("CN=Test TLS Server")

    private val opened = mutableListOf<AutoCloseable>()

    @AfterTest
    fun close() = opened.forEach { it.close() }

    /** A TLS server for [name] that answers each connection with [answer] and keeps what it read. */
    private inner class Server(name: String = host, private val answer: (OutputStream) -> Unit) : AutoCloseable {
        val requests = CopyOnWriteArrayList<String>()
        val cutOff = CountDownLatch(1)
        private val socket: ServerSocket

        init {
            val chain = arrayOf(certificate(identity, authority, 21) { signs(name) }, authorityCertificate)
            val keys = KeyStore.getInstance("PKCS12").apply { load(null, null) }
            keys.setKeyEntry("server", identity.keys.private, CharArray(0), chain)
            val managers = KeyManagerFactory.getInstance("PKIX").apply { init(keys, CharArray(0)) }.keyManagers
            val context = SSLContext.getInstance("TLS").apply { init(managers, null, null) }
            socket = context.serverSocketFactory.createServerSocket(0, 5, loopback)
            opened += this
            thread(isDaemon = true) {
                while (true) serve(try { socket.accept() } catch (_: Exception) { break })
            }
        }

        val port get() = socket.localPort
        val url get() = "https://$host:$port/path?x=1"

        private fun serve(connection: Socket) = try {
            connection.use {
                val text = StringBuilder()
                val input = it.getInputStream()
                while ("\r\n\r\n" !in text) text.append(input.read().also { byte -> check(byte != -1) }.toChar())
                val length = Regex("Content-Length: ([0-9]+)").find(text)?.groupValues?.get(1)?.toInt() ?: 0
                requests += text.toString() + input.readNBytes(length).decodeToString()
                answer(it.getOutputStream())
            }
        } catch (_: Exception) {
            cutOff.countDown()
        }

        override fun close() = socket.close()
    }

    private fun answering(text: String) = Server { it.write(text.toByteArray(Charsets.ISO_8859_1)) }

    private val trusting: SSLSocketFactory = run {
        val store = KeyStore.getInstance("PKCS12").apply { load(null, null) }
        store.setCertificateEntry("authority", authorityCertificate)
        val managers = TrustManagerFactory.getInstance("PKIX").apply { init(store) }.trustManagers
        SSLContext.getInstance("TLS").apply { init(null, managers, null) }.socketFactory
    }

    private val lab = Policy(labLocalHosts = setOf(host))

    private fun transport(
        policy: Policy = lab, sockets: SSLSocketFactory = trusting, limit: Long = 8_000,
        resolve: (String) -> List<InetAddress> = { listOf(loopback) },
    ) = HttpsTransport(policy, sockets, limit, resolve)

    private fun get(url: String) = HttpRequest("GET", url, listOf("Host" to host, "Connection" to "close"), ByteArray(0))
    private fun fetch(server: Server, transport: Transport = transport()) = transport.fetch(get(server.url))
    private fun code(exchange: () -> Unit) = assertFailsWith<Refused> { exchange() }.code

    private val ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

    // M-ua, at the wire: a header the caller did not name.
    @Test
    fun onlyTheCallersBytesAreSent() {
        val server = answering(ok)
        fetch(server)
        assertEquals(listOf("GET /path?x=1 HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n"), server.requests)

        val url = "https://$host:${server.port}"
        val reply = transport().post(Requests.response(url, "a.b.c.d.e"), "")
        assertEquals(200 to "ok", reply.status to reply.body.decodeToString())
        assertEquals(
            "POST / HTTP/1.1\r\nHost: $host:${server.port}\r\nAccept: application/json\r\n" +
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 18\r\nConnection: close\r\n\r\nresponse=a.b.c.d.e",
            server.requests.last(),
        )
    }

    // Twin theNamedHostIsAdmitted. M-addr-off, and M-address-first: only the first address is judged.
    @Test
    fun loopbackIsRefused() {
        val server = answering(ok)
        val public = InetAddress.getByName("9.9.9.9")
        for (addresses in listOf(listOf(loopback), listOf(public, loopback))) {
            val transport = transport(Policy()) { addresses }
            assertEquals("fetch_address", code { fetch(server, transport) })
            // ru-resolves-private: response_uri names a host that resolves to a private address.
            assertEquals("send_address", code { transport.post(get(server.url), "") })
        }
        assertEquals("fetch_address", code { fetch(server, transport(Policy(labLocalHosts = setOf("other.test.example")))) })
        assertEquals("fetch_address", code { fetch(server, transport(Policy(labLocalHosts = setOf("test.example")))) })
        assertEquals(emptyList<String>(), server.requests)
    }

    @Test
    fun theNamedHostIsAdmitted() = assertEquals(200, fetch(answering(ok)).status)

    // Twin theNamedHostIsAdmitted. M-hostname-off: the certificate's name is not compared.
    @Test
    fun aCertificateForAnotherName() {
        val server = Server("other.test.example") { it.write(ok.encodeToByteArray()) }
        assertEquals("fetch_tls", code { fetch(server) })
        assertEquals("send_tls", code { transport().post(get(server.url), "") })
        assertEquals(emptyList<String>(), server.requests)
    }

    // Twin theNamedHostIsAdmitted. Mutant: a trust manager that accepts every chain.
    @Test
    fun aCertificateUnderAnUnknownRoot() {
        val server = answering(ok)
        val byDefault = HttpsTransport(lab) { listOf(loopback) }
        assertEquals("fetch_tls", code { fetch(server, byDefault) })
        assertEquals(emptyList<String>(), server.requests)
    }

    // M-follow: the Location of a redirect is fetched.
    @Test
    fun noRedirectIsFollowed() {
        lateinit var server: Server
        server = Server { it.write("HTTP/1.1 302 Found\r\nLocation: ${server.url}\r\nContent-Length: 0\r\n\r\n".encodeToByteArray()) }
        assertEquals(302, fetch(server).status)
        assertEquals(1, server.requests.size)
    }

    // A name that changes its address between the check and the connection gains nothing.
    // M-resolve-twice: the connection goes to the name.
    @Test
    fun theNameIsResolvedOnce() {
        val names = mutableListOf<String>()
        val server = answering(ok)
        fetch(server, transport { names += it; if (names.size == 1) listOf(loopback) else throw UnknownHostException() })
        assertEquals(listOf(host), names)
    }

    // M-proxy: the JVM's proxy properties decide where the connection goes.
    @Test
    fun proxiesAreIgnored() {
        val proxied = CopyOnWriteArrayList<Socket>()
        val proxy = ServerSocket(0, 5, loopback).also(opened::add)
        thread(isDaemon = true) {
            while (true) try { proxy.accept().use { proxied += it } } catch (_: Exception) { break }
        }
        val port = proxy.localPort.toString()
        val properties = listOf("http.proxyHost", "https.proxyHost", "socksProxyHost").map { it to "127.0.0.1" } +
            listOf("http.proxyPort", "https.proxyPort", "socksProxyPort").map { it to port } +
            listOf("http.nonProxyHosts", "socksNonProxyHosts").map { it to "" } // else loopback is never proxied
        properties.forEach { (name, value) -> System.setProperty(name, value) }
        try {
            // The properties reach an ordinary socket to the same address, so the test can see them ignored.
            runCatching { Socket().use { it.connect(InetSocketAddress(loopback, 9), 2_000) } }
            assertEquals(1, proxied.size, "the proxy properties have no effect in this JVM")
            assertEquals(200, fetch(answering(ok)).status)
            assertEquals(1, proxied.size, "the exchange went to the proxy")
        } finally {
            properties.forEach { (name, _) -> System.clearProperty(name) }
        }
    }

    private fun body(text: String) = fetch(answering(text)).body.decodeToString()
    private fun failure(text: String) = code { fetch(answering(text)) }

    @Test
    fun repliesAreRead() {
        assertEquals("ok", body(ok))
        assertEquals("ok", body("HTTP/1.1 200\r\ncontent-length:2\r\nCONTENT-LENGTH: 2 \r\n\r\nokmore"))
        assertEquals("abcde", body("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nTrailer: 1\r\n\r\n"))
        assertEquals("until the end", body("HTTP/1.0 200 OK\r\n\r\nuntil the end"))
        val reply = fetch(answering("HTTP/1.1 404 Not Found\r\nA: 1\r\nB:2\r\na: 3\r\nContent-Length: 0\r\n\r\n"))
        assertEquals(404, reply.status)
        assertEquals(listOf("A" to "1", "B" to "2", "a" to "3", "Content-Length" to "0"), reply.headers)
        assertContentEquals(ByteArray(0), reply.body)
    }

    // Twin repliesAreRead. Mutants: take the first of two lengths, read a coding the client does not
    // know as the body, accept a short body.
    @Test
    fun unclearRepliesFail() {
        val head = "HTTP/1.1 200 OK\r\n"
        for (reply in listOf(
            "${head}Content-Length: 2\r\nContent-Length: 3\r\n\r\nokk",
            "${head}Content-Length: +2\r\n\r\nok",
            "${head}Content-Length: 2, 2\r\n\r\nok",
            "${head}Content-Length: \r\n\r\nok",
            "${head}Content-Length: 5\r\n\r\nok",
            "${head}Transfer-Encoding: gzip\r\n\r\nok",
            "${head}Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            "${head}Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "${head}Transfer-Encoding: chunked\r\n\r\n-1\r\n\r\n",
            "${head}Transfer-Encoding: chunked\r\n\r\n2\r\nokay\r\n0\r\n\r\n",
            "${head}no colon\r\n\r\n",
            "${head}: no name\r\n\r\n",
            "HTTP/2 200\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "",
        )) assertEquals("fetch_failed", failure(reply), reply)
    }

    // Twin atTheSizeLimits. M-body-bound and M-header-bound, at the wire.
    @Test
    fun oversizeReplies() {
        val head = "HTTP/1.1 200 OK\r\n"
        val tooLong = "a".repeat(64 * 1024 + 1)
        for (reply in listOf(
            "${head}Content-Length: 65537\r\n\r\n",
            "${head}Content-Length: 99999999999\r\n\r\n",
            "$head\r\n$tooLong",
            "${head}Transfer-Encoding: chunked\r\n\r\n10000\r\n${tooLong.drop(1)}\r\n1\r\n",
            "${head}X: ${"a".repeat(16 * 1024)}\r\n\r\n",
            "${head}Transfer-Encoding: chunked\r\n\r\n0\r\n${"X: 1\r\n".repeat(3000)}\r\n",
        )) assertEquals("fetch_oversize", failure(reply), reply.take(80))
        val server = answering("${head}Content-Length: 16385\r\n\r\n")
        assertEquals("send_oversize", code { transport().post(get(server.url), "") })
    }

    @Test
    fun atTheSizeLimits() {
        val body = "a".repeat(64 * 1024)
        assertEquals(body, body("HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n$body"))
        assertEquals(body, body("HTTP/1.1 200 OK\r\n\r\n$body"))
    }

    // Each read ends well inside a socket timeout. M-time-per-read: only single reads are bounded.
    @Test
    fun aServerThatNeverFinishes() {
        val server = Server { out ->
            out.write("HTTP/1.1 200 OK\r\n\r\n".encodeToByteArray())
            while (true) { out.write('a'.code); out.flush(); Thread.sleep(20) }
        }
        val started = System.nanoTime()
        assertEquals("fetch_timeout", code { fetch(server, transport(limit = 700)) })
        assertEquals("send_timeout", code { transport(limit = 700).post(get(server.url), "") })
        val millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
        assert(millis in 1_400..4_000) { "two exchanges limited to 700 ms took $millis ms" }
        assert(server.cutOff.await(5, TimeUnit.SECONDS)) { "the connection stayed open after the limit" }
    }

    // The limit covers the name lookup and the handshake. Mutant: start the clock at the connection.
    @Test
    fun aNameOrHandshakeThatNeverFinishes() {
        val silent = ServerSocket(0, 5, loopback).also(opened::add)
        val slow = transport(limit = 300) { Thread.sleep(20_000); listOf(loopback) }
        val started = System.nanoTime()
        assertEquals("fetch_timeout", code { slow.fetch(get("https://$host:${silent.localPort}/")) })
        assertEquals("fetch_timeout", code { transport(limit = 300).fetch(get("https://$host:${silent.localPort}/")) })
        assert(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 4_000)
    }

    @Test
    fun aServerThatIsNotThere() {
        val port = ServerSocket(0, 1, loopback).use { it.localPort }
        assertEquals("fetch_failed", code { transport().fetch(get("https://$host:$port/")) })
        assertEquals("fetch_failed", code { transport { throw UnknownHostException() }.fetch(get("https://$host/")) })
        assertEquals("fetch_failed", code { transport { emptyList() }.fetch(get("https://$host/")) })
    }
}
