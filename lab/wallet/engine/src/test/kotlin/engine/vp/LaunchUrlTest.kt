// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class LaunchUrlTest {
    private val hash = "A".repeat(43)
    private val client = "client_id=x509_hash%3A$hash"
    private val reference = "request_uri=https%3A%2F%2Fverifier.example%2Frequest%2Fabc"
    private val control = "openid4vp://?$client&$reference"
    private val ok = Launch("x509_hash:$hash", "https://verifier.example/request/abc", Method.GET)

    private fun withUri(uri: String) = "openid4vp://?$client&request_uri=" + URLEncoder.encode(uri, Charsets.UTF_8)

    private fun parse(url: String) = LaunchUrl.parse(url, Policy())

    private fun checkChange(url: String, expected: Launch) {
        assertEquals(ok, parse(control), "control")
        assertEquals(expected, parse(url), "changed URL")
    }

    private fun refuses(url: String, code: String) {
        assertEquals(ok, parse(control), "control")
        assertEquals(code, assertFailsWith<Refused> { parse(url) }.code, "changed URL")
    }

    private fun badUri(uri: String) = refuses(withUri(uri), "url_request_uri_scheme")
    private fun badAddress(host: String) {
        refuses(withUri(ok.requestUri.replace("verifier.example", host)), "url_request_uri_address")
        refuses(withUri("https://$host/"), "url_request_uri_address")
    }

    // The default and explicit GET cases are twins.
    // Mutant: default to POST.
    @Test
    fun defaultGet() {
        assertEquals(ok, parse(control))
    }

    // Mutant: remove "get" from the allowed methods.
    @Test
    fun explicitGet() {
        assertEquals(ok, parse("$control&request_uri_method=get"))
    }

    // Mutant: map "post" to GET.
    @Test
    fun explicitPost() {
        checkChange("$control&request_uri_method=post", ok.copy(method = Method.POST))
    }

    // Mutant: count UTF-16 code units alone for the launch URL.
    @Test
    fun launchSizeCountsUtf8Bytes() {
        val limit = "$control&pad=".padEnd(8190, 'a') + "é"
        checkChange(limit, ok)
        refuses(limit + "a", "url_oversize")
        refuses("$control&pad=".padEnd(8193, 'a'), "url_oversize")
    }

    // Mutant: let the last value win.
    @Test
    fun repeatedClientId() {
        refuses("$control&$client", "url_param_duplicate")
    }

    // Mutant: compare raw parameter names.
    @Test
    fun escapedDuplicateName() {
        refuses("$control&client%5Fid=x509_hash%3A$hash", "url_param_duplicate")
    }

    // Mutant: preserve a literal plus when decoding names.
    @Test
    fun duplicateUnknownNamesUseFormDecoding() {
        refuses("$control&a+b=1&a%20b=2", "url_param_duplicate")
    }

    // Mutant: keep the raw field on a malformed escape.
    @Test
    fun malformedForm() {
        refuses("$control&extra=%zz", "url_param_duplicate")
        refuses("$control&%=1", "url_param_duplicate")
    }

    // Mutant: default a missing client ID to an empty prefix.
    @Test
    fun missingClientId() {
        refuses("openid4vp://?$reference", "url_client_id_missing")
    }

    // Mutant: check only for a null client ID.
    @Test
    fun emptyClientId() {
        refuses("openid4vp://?client_id=&$reference", "url_client_id_missing")
    }

    // Mutant: report a missing URI for every request by value.
    @Test
    fun requestByValue() {
        refuses(control.replace("request_uri=", "request="), "url_request_by_value")
        refuses("openid4vp://?$client&request=", "url_request_by_value")
    }

    // Mutant: ignore request when request_uri is present.
    @Test
    fun requestAndUri() {
        refuses("$control&request=jwt", "url_request_and_uri")
        refuses("$control&request=", "url_request_and_uri")
    }

    // Mutant: default a missing request URI to the empty string.
    @Test
    fun missingRequestUri() {
        refuses("openid4vp://?$client", "url_request_uri_missing")
    }

    // Mutant: lowercase the method before comparing it.
    @Test
    fun uppercaseMethod() {
        refuses("$control&request_uri_method=POST", "url_request_uri_method")
    }

    // Mutant: accept "put" as "post".
    @Test
    fun unsupportedMethod() {
        refuses("$control&request_uri_method=put", "url_request_uri_method")
    }

    // Mutant: treat an empty method as absent.
    @Test
    fun emptyMethod() {
        refuses("$control&request_uri_method=", "url_request_uri_method")
    }

    // Mutant: allow any prefix followed by a colon.
    @Test
    fun unsupportedPrefixes() {
        for (prefix in listOf("x509_san_dns", "redirect_uri", "origin", "x509_hash_extra")) {
            refuses(control.replace("x509_hash", prefix), "url_prefix")
        }
    }

    // Mutant: compare the prefix without regard to case.
    @Test
    fun uppercasePrefix() {
        refuses(control.replace("x509_hash", "X509_HASH"), "url_prefix")
    }

    // Mutant: allow pre-registered clients.
    @Test
    fun noColon() {
        refuses(control.replace("x509_hash%3A", ""), "url_prefix")
        refuses(control.replace("%3A$hash", ""), "url_prefix")
    }

    // Mutant: allow HTTP as well as HTTPS.
    @Test
    fun httpUri() {
        badUri("http://verifier.example/request/abc")
    }

    // Mutant: allow a missing scheme.
    @Test
    fun relativeUri() {
        badUri("//verifier.example/request/abc")
        badUri("/request/abc")
    }

    // Mutant: remove the host requirement.
    @Test
    fun missingHost() {
        badUri("https:///request/abc")
        badUri("https:request")
        badUri("")
    }

    // Mutant: omit the userinfo check.
    @Test
    fun userInfo() {
        badUri("https://user@verifier.example/request/abc")
        badUri("https://@verifier.example/request/abc")
    }

    // Mutant: omit the fragment check.
    @Test
    fun fragment() {
        badUri(ok.requestUri + "#part")
        badUri(ok.requestUri + "#")
    }

    // Mutant: drop the limit on the request URI.
    @Test
    fun requestSize() {
        val limit = ok.requestUri.padEnd(2048, 'a')
        checkChange(withUri(limit), ok.copy(requestUri = limit))
        badUri(limit + "a")
    }

    // RFC 3986 section 2: a URI is ASCII. preserveInnerQuery is the twin with an escape.
    // Mutant: drop the character check.
    @Test
    fun uriOutsideAscii() {
        badUri(ok.requestUri + "/\u00e9")
        badUri(ok.requestUri + "?a=\u4e2d")
    }

    // Mutant: replace malformed UTF-8 as URLDecoder does.
    @Test
    fun malformedUtf8() {
        refuses("$control%FF", "url_param_duplicate")
        refuses("$control%C3", "url_param_duplicate")
        checkChange("$control&pad=%C3%A9", ok)
    }

    // RFC 3986 section 3.2.3 takes any digits; a TCP port is 1 to 65535.
    // Mutant: drop the port check.
    @Test
    fun port() {
        for (port in listOf("1", "8443", "65535")) {
            val uri = "https://verifier.example:$port/request/abc"
            checkChange(withUri(uri), ok.copy(requestUri = uri))
        }
        for (port in listOf("0", "65536", "99999", "4294967739")) badUri("https://verifier.example:$port/request/abc")
    }

    // Mutant: read the query up to the end of the URL.
    @Test
    fun fragmentIsNotQuery() {
        checkChange("$control#&client_id=x", ok)
    }

    // Mutant: start the query at the last question mark.
    @Test
    fun queryStartsAtTheFirstQuestionMark() {
        checkChange("$control&x=a?b", ok)
    }

    // Mutant: omit the localhost comparison.
    @Test
    fun localhost() {
        badAddress("localhost")
    }

    // Mutant: keep the trailing dot during the localhost comparison.
    @Test
    fun localhostWithRootDot() {
        badAddress("LOCALHOST.")
        badAddress("localhost.")
        badAddress("LoCaLhOsT")
    }

    // One address inside each block that is not public, and the first or last address of some.
    // Mutant: drop any one block from the table.
    @Test
    fun ipv4() {
        for (host in listOf(
            "0.0.0.0", "10.0.0.5", "100.64.0.1", "127.0.0.1", "127.255.255.255", "169.254.169.254", "172.16.0.1",
            "172.31.255.255", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.19.255.255",
            "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
        )) badAddress(host)
    }

    // Mutant: admit every IPv6 literal.
    @Test
    fun ipv6() {
        for (host in listOf(
            "[::]", "[::1]", "[::ffff:10.0.0.5]", "[64:ff9b::a00:5]", "[2001::1]", "[2001:db8::1]", "[2002:a00:5::1]",
            "[3fff::1]", "[fc00::1]", "[fe80::1]", "[ff02::1]",
        )) badAddress(host)
    }

    // The twins of the two tests above: a literal inside public address space, and the neighbors of
    // three blocks. Mutant: refuse every literal.
    @Test
    fun publicLiterals() {
        for (host in listOf("9.9.9.9", "11.0.0.1", "100.128.0.1", "172.32.0.1", "[2620:fe::fe]")) {
            val uri = "https://$host/request/abc"
            checkChange(withUri(uri), ok.copy(requestUri = uri))
        }
    }

    // Mutant: recognize only decimal IPv4 components.
    @Test
    fun alternateIpv4() {
        for (host in listOf("0x7f.1", "127.1", "0177.0.0.1", "2130706433", "0X7F000001.")) {
            badAddress(host)
        }
    }

    // Mutant: form-decode the request URI twice.
    @Test
    fun preserveInnerQuery() {
        val uri = ok.requestUri + "?a=1%26b&token=x+y"
        checkChange(withUri(uri), ok.copy(requestUri = uri))
    }

    // Mutant: refuse extra query parameters.
    @Test
    fun ignoreExtraParameter() {
        checkChange("$control&extra=1", ok)
        checkChange("$control&response_type=other", ok)
    }

    // Mutant: check duplicates before size.
    @Test
    fun sizeBeforeDuplicate() {
        refuses("$control&$client".padEnd(8193, 'a'), "url_oversize")
    }

    // Mutant: check client_id presence before decoding the form.
    @Test
    fun duplicateBeforeClientId() {
        refuses("openid4vp://?$reference&$reference", "url_param_duplicate")
    }

    // Mutant: check for a missing request URI before client_id.
    @Test
    fun clientIdBeforeRequest() {
        refuses("openid4vp://?", "url_client_id_missing")
    }

    // Mutant: check the method before requiring the request URI.
    @Test
    fun requestBeforeMethod() {
        refuses("openid4vp://?$client&request_uri_method=put", "url_request_uri_missing")
    }

    // Mutant: check the prefix before the method.
    @Test
    fun methodBeforePrefix() {
        refuses(control.replace("x509_hash", "origin") + "&request_uri_method=put", "url_request_uri_method")
    }

    // Mutant: validate the URI before the prefix.
    @Test
    fun prefixBeforeUri() {
        refuses(control.replace("x509_hash", "origin").replace("https", "http"), "url_prefix")
    }
}
