// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.coroutines.runBlocking
import java.lang.reflect.Modifier
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.reflect.KClass
import kotlin.reflect.KVisibility
import kotlin.reflect.full.companionObject
import kotlin.reflect.full.declaredMembers
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** One view, one grant: given once, in time, by its digest. The holder keys sign for nothing else. */
class GrantTest {
    private val wallet = Wallet().apply { addSdJwt(PID_TYPE, PID_CLAIMS); addMdoc(MDL_ELEMENTS) }
    private val queries = arrayOf(askSdJwt("pid", arr("given_name")), askMdoc("mdl", "given_name"))

    private var now: Instant = T0
    private var nanos = 0L
    private fun shown(times: Times = Times(null, null, null)): Spent.Grant {
        now = T0
        nanos = 0
        return Spent.Grant(agreed(wallet.store.read(), *queries, times = times), { now }, { nanos })
    }

    private fun Spent.Grant.give() = spend(consented.digest)
    private fun code(act: () -> Unit): String? = try {
        act()
        null
    } catch (e: Refused) {
        e.code
    }

    private fun seconds(count: Long) = count * 1_000_000_000

    // M-digest-off, M-mismatch-keeps-grant: a wrong digest uses the grant up as well.
    @Test
    fun aGrantNamesTheView() {
        val wrong = shown()
        assertEquals("grant_mismatch", code { wrong.spend("x") })
        assertEquals("grant_spent", code { wrong.give() })
        assertEquals("grant_mismatch", code { shown().spend("") })
        val grant = shown()
        assertEquals(grant.consented, grant.give().consented)
    }

    // M-spend-unrecorded.
    @Test
    fun aGrantIsGivenOnce() {
        val grant = shown()
        assertEquals(null, code { grant.give() })
        assertEquals("grant_spent", code { grant.give() })
    }

    // M-check-then-set: without the lock both threads find the grant unspent and wait in the clock.
    @Test
    fun twoGrantsAtOnceAreOne() {
        val both = CountDownLatch(2)
        var made = false
        val grant = Spent.Grant(agreed(wallet.store.read(), *queries), {
            if (made) {
                both.countDown()
                both.await(400, TimeUnit.MILLISECONDS)
            }
            T0
        }, { 0 })
        made = true
        val codes = java.util.Collections.synchronizedList(mutableListOf<String?>())
        List(2) { thread { codes += code { grant.give() } } }.forEach { it.join() }
        assertEquals(setOf(null, "grant_spent"), codes.toSet())
    }

    // M-deny-unlocked, M-deny-unrecorded. The no comes while the yes reads the clock.
    @Test
    fun aGrantAndADenialAtOnceAreOne() {
        val (reading, denied) = List(2) { CountDownLatch(1) }
        var made = false
        val grant = Spent.Grant(agreed(wallet.store.read(), *queries), {
            if (made) {
                reading.countDown()
                denied.await(400, TimeUnit.MILLISECONDS)
            }
            T0
        }, { 0 })
        made = true
        var given: String? = "nothing"
        val giving = thread { given = code { grant.give() } }
        reading.await()
        assertEquals("grant_spent", code { grant.deny() })
        denied.countDown()
        giving.join()
        assertEquals(null, given)

        val no = shown()
        assertEquals(no.consented, no.deny())
        assertEquals("grant_spent", code { no.deny() })
        assertEquals("grant_spent", code { no.give() })
    }

    // M-no-deadline, M-deadline-wall-clock, M-deadline-nanotime-only, M-deadline-strict.
    @Test
    fun aGrantLastsTwoMinutesOnEitherClock() {
        fun after(nano: Long, wall: Duration): String? {
            val grant = shown()
            nanos = seconds(nano)
            now = T0.plus(wall)
            return code { grant.give() }
        }
        assertEquals(null, after(120, Duration.ofSeconds(120)))
        assertEquals("grant_expired", after(121, Duration.ofSeconds(121)))
        assertEquals("grant_expired", after(121, Duration.ofHours(-1)), "the wall clock was set back")
        assertEquals("grant_expired", after(10, Duration.ofHours(1)), "the device slept")
        assertEquals("grant_expired", after(0, Duration.ofSeconds(121)))
    }

    // M-expired-again: an expired grant can be tried until a clock is set back.
    @Test
    fun anExpiredGrantIsGone() {
        val grant = shown()
        nanos = seconds(121)
        assertEquals("grant_expired", code { grant.give() })
        nanos = 0
        assertEquals("grant_spent", code { grant.give() })
    }

    // M-time-at-grant-off.
    @Test
    fun theRequestStillHoldsAtTheGrant() {
        fun at(offset: Long, times: Times): String? {
            val grant = shown(times)
            now = T0.plusSeconds(offset)
            return code { grant.give() }
        }
        val epoch = T0.epochSecond.toDouble()
        val ends = Times(exp = epoch + 60, nbf = null, iat = null)
        assertEquals(null, at(59, ends))
        assertEquals("ro_time_at_grant", at(60, ends))
        val starts = Times(exp = null, nbf = epoch, iat = null)
        assertEquals(null, at(0, starts))
        assertEquals("ro_time_at_grant", at(-1, starts))
        val made = Times(exp = null, nbf = null, iat = epoch)
        assertEquals(null, at(-300, made))
        assertEquals("ro_time_at_grant", at(-301, made))
    }

    // ------------------------------------------------------------------ the keys

    // M-slot-reused: the key signs again for the same share.
    @Test
    fun eachShareIsSignedOnce() = runBlocking {
        val spent = shown().give()
        val signs = wallet.signs
        wallet.custody.sign(spent, 0)
        wallet.custody.sign(spent, 1)
        assertEquals(2, wallet.signs - signs)
        assertEquals("share_signed", code { runBlocking { wallet.custody.sign(spent, 0) } })
        assertEquals(2, wallet.signs - signs)
    }

    // M-take-unlocked. The test holds the lock, so a share that is given out now was taken without it.
    @Test
    fun aShareIsTakenUnderTheLock() {
        val spent = shown().give()
        val taking = synchronized(spent) {
            thread { spent.take(0) }.also {
                it.join(1_000)
                assert(it.isAlive) { "the share did not wait for the lock" }
            }
        }
        taking.join()
        assertEquals("share_signed", code { spent.take(0) })
    }

    // M-retired-unread.
    @Test
    fun aRetiredKeySignsNothing() {
        val wallet = Wallet().apply { addSdJwt(PID_TYPE, PID_CLAIMS); addSdJwt(IDENTITY_TYPE, IDENTITY_CLAIMS) }
        fun sign(query: Array<kotlinx.serialization.json.JsonObject>) = code {
            val grant = Spent.Grant(agreed(wallet.store.read(), *query), { T0 }, { 0 })
            runBlocking { wallet.custody.sign(grant.give(), 0) }
        }
        val pid = arrayOf(askSdJwt("pid"))
        assertEquals(null, sign(pid))
        wallet.custody.retire(wallet.store.read().first().ref)
        assertEquals("key_retired", sign(pid))
        assertEquals(null, sign(arrayOf(askSdJwt("other", type = IDENTITY_TYPE))))
        assertEquals(2, wallet.signs)
    }

    private fun KClass<*>.open() = declaredMembers.filter { it.visibility == KVisibility.PUBLIC }
        .map { member -> member.name + member.parameters.drop(1).joinToString(prefix = "(", postfix = ")") { it.type.toString().substringAfterLast('.') } }.sorted()

    // Mutants: a public function that takes a ByteArray, a String, a ByteString or a DataItem to sign.
    @Test
    fun theKeysSignNothingTheyAreHanded() {
        assertEquals(listOf("newKey(String)", "retire(String)", "sign(Spent, Int)"), Custody::class.open())
        assertEquals(listOf("create()"), Custody::class.companionObject!!.open())
    }

    // Mutants: each of the three as a data class, whose copy makes a second one.
    @Test
    fun whatWasAgreedCannotBeMadeTwice() {
        for (one in listOf(Consented::class, Share::class, Spent::class)) {
            val made = one.java.declaredConstructors.filterNot { it.isSynthetic }
            assertEquals(listOf(true), made.map { Modifier.isPrivate(it.modifiers) }, "$one")
            assertEquals(emptyList(), one.java.declaredMethods.filter { it.name.startsWith("copy") }.map { it.name }, "$one")
        }
    }
}
