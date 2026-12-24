// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import androidx.credentials.registry.digitalcredentials.mdoc.MdocEntry
import androidx.credentials.registry.digitalcredentials.sdjwt.SdJwtEntry
import androidx.test.ext.junit.runners.AndroidJUnit4
import engine.vp.MDL_ELEMENTS
import engine.vp.MDL_TYPE
import engine.vp.PID_CLAIMS
import engine.vp.PID_TYPE
import engine.vp.issueMdoc
import engine.vp.issueSdJwt
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What the phone's credential service is told of the IDs, and when. The test stands in for the service. */
@RunWith(AndroidJUnit4::class)
class RegistryTest : Walk() {
    private val service = Told()
    private val registry = Registry(app, service)

    @Test
    fun everyChangeIsTold() = runBlocking {
        val wallet = PhoneWallet(registry)
        val (id, idKey) = wallet.begin("dc+sd-jwt", PID_TYPE)
        assertEquals(0, service.given.size, "a key is no ID")
        wallet.finish(id, issueSdJwt(PID_TYPE, idKey, PID_CLAIMS))
        val first = service.given.first()
        assertEquals(listOf(PID_TYPE), first.map { (it as SdJwtEntry).verifiableCredentialType })
        assertEquals(mapOf(first.single().id to id), registry.ids)

        val (license, licenseKey) = wallet.begin("mso_mdoc", MDL_TYPE)
        wallet.finish(license, issueMdoc(MDL_TYPE, licenseKey, MDL_ELEMENTS))
        val both = service.given.first()
        assertEquals(listOf(SdJwtEntry::class, MdocEntry::class), both.map { it::class })
        assertEquals(both.map { it.id }.zip(listOf(id, license)).toMap(), registry.ids, "the numbers are replaced as a whole")
        assertTrue(first.none { it.id in registry.ids }, "an old number counts no longer")
        for (claim in (both[0] as SdJwtEntry).claims) assertNull(claim.value, "no value is told")
        for (field in (both[1] as MdocEntry).fields) assertNull(field.fieldValue, "no value is told")

        assertEquals(registry.ids, Registry(app, service).ids, "the numbers are there for the next process")
        service.takes = false
        registry.offer(emptyList())
        assertEquals(emptyMap(), registry.ids, "they are taken back even if the service does not answer")
    }

    /** The IDs are held in memory, so a new start has none. */
    @Test
    fun anIdThatIsGoneIsNotOffered() {
        runBlocking {
            val wallet = PhoneWallet(registry)
            val (id, idKey) = wallet.begin("dc+sd-jwt", PID_TYPE)
            wallet.finish(id, issueSdJwt(PID_TYPE, idKey, PID_CLAIMS))
            assertEquals(1, registry.ids.size)
        }
        run.runOnMainSync { app.onCreate() }
        assertEquals(emptyList(), app.wallet.held())
        assertEquals(emptyMap(), registry.ids)
        runBlocking { registry.offer(app.wallet.held()) }
        assertEquals(emptyList(), service.given.first(), "the service has nothing left to offer")
    }
}
