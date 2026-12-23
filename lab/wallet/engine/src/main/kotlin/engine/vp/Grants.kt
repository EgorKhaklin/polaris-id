// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import java.time.Duration
import java.time.Instant

/** A grant that was spent, at [at]. The holder keys sign for nothing else, and only a [Grant] makes one. */
class Spent private constructor(val consented: Consented, val at: Instant) {
    private val signed = mutableSetOf<Int>()

    /** Share [number], for the one signature it gets. */
    @Synchronized
    fun take(number: Int): Share {
        if (!signed.add(number)) throw Refused("share_signed", "this part of the answer was already signed")
        return consented.shares[number]
    }

    /** The holder's one chance to answer one view, with a yes or a no. The yes is for 120 s from the view. */
    class Grant(val consented: Consented, private val clock: () -> Instant, private val nanoTime: () -> Long) {
        private val shownAt = clock()
        private val shownNanos = nanoTime()
        private var spent = false

        /** Spends the grant, whatever comes of it: a [digest] that is not the view's uses it up as well. */
        @Synchronized
        fun spend(digest: String): Spent {
            if (spent) throw Refused("grant_spent", "this view was already answered")
            val now = clock()
            spent = true
            if (digest != consented.digest) throw Refused("grant_mismatch", "the grant is not for the view that was shown")
            // nanoTime stands still while a device sleeps, and the wall clock can be set back. Either one ends it.
            if (nanoTime() - shownNanos > LIFETIME.toNanos() || Duration.between(shownAt, now) > LIFETIME) {
                throw Refused("grant_expired", "the view was shown more than ${LIFETIME.toSeconds()} s ago")
            }
            consented.times.fault(now)?.let { throw Refused("ro_time_at_grant", "the Request Object's $it") }
            return Spent(consented, now)
        }

        /** Spends the grant on a no: nothing is signed for this view. */
        @Synchronized
        fun deny(): Consented {
            if (spent) throw Refused("grant_spent", "this view was already answered")
            spent = true
            return consented
        }
    }

    private companion object {
        val LIFETIME: Duration = Duration.ofSeconds(120)
    }
}
