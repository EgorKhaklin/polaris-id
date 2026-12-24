// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

/** Where an answer goes. Its signatures are bound to this, so a verifier that checks them refuses it anywhere else. */
sealed interface Destination {
    /** The address in a Request Object that a launch URL led to. */
    class Address(val clientId: String, val responseUri: String) : Destination

    /**
     * The page that called the Digital Credentials API. [origin] is the platform's word and never the
     * request's. The answer goes back to the platform under the [protocol] the page asked with.
     */
    class Page(val origin: String, val protocol: String) : Destination
}
