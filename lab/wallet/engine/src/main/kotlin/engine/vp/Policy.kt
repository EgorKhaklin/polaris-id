// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Profile

/**
 * The choices the specifications leave to a wallet, as data. The defaults are the HAIP profile,
 * the error codes OpenID4VP 1.0 section 8.5 names and HAIP's defaults for what a verifier omits.
 */
data class Policy(
    val profile: Profile = Profile.HAIP,
    /** Off, every error that may leave is access_denied. */
    val clauseErrors: Boolean = true,
    /** On, a verifier that omits vp_formats_supported or its enc list is refused. */
    val strictVerifierRules: Boolean = false,
    /** On, response_uri's host must be a DNS name in the verifier's certificate. */
    val responseHostRule: Boolean = false,
    /** On, a page at http://localhost with a port may ask through the platform. For a page on the developer's own machine. */
    val localhostOrigin: Boolean = false,
)

/** Every limit on what a verifier can make the engine read, in one place. */
object Bounds {
    const val LAUNCH_URL_BYTES = 8192
    const val URI_BYTES = 2048
    const val FETCH_HEADER_BYTES = 16 * 1024
    const val FETCH_BODY_BYTES = 64 * 1024
    const val REPLY_BODY_BYTES = 16 * 1024
    const val PLATFORM_REQUEST_BYTES = 128 * 1024
    const val SIGNATURES = 4
    const val EXCHANGE_MILLIS = 10_000L
    const val CONNECT_MILLIS = 5_000L
    const val JSON_DEPTH = 32
    const val X5C_CERTIFICATES = 4
    const val X5C_DER_BYTES = 8192
    const val JWKS_KEYS = 8
    const val ENC_VALUES = 8
    const val NONCE_CHARS = 1024
    const val STATE_CHARS = 1024
    const val CREDENTIAL_QUERIES = 8
    const val CREDENTIAL_SETS = 8
    const val SET_OPTIONS = 8
    const val OPTION_IDS = 8
    const val CLAIMS = 64
    const val CLAIM_SETS = 16
    const val CLAIM_SET_IDS = 64
    const val PATH_COMPONENTS = 8
    const val CLAIM_VALUES = 32
    const val ID_CHARS = 64
    const val HELD_CREDENTIALS = 16
}
