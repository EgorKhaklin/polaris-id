// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.content.Context
import android.graphics.Bitmap
import androidx.core.graphics.drawable.toBitmap
import androidx.credentials.registry.digitalcredentials.mdoc.MdocEntry
import androidx.credentials.registry.digitalcredentials.mdoc.MdocField
import androidx.credentials.registry.digitalcredentials.openid4vp.OpenId4VpRegistry
import androidx.credentials.registry.digitalcredentials.sdjwt.SdJwtClaim
import androidx.credentials.registry.digitalcredentials.sdjwt.SdJwtEntry
import androidx.credentials.registry.provider.ClearCredentialRegistryException
import androidx.credentials.registry.provider.ClearCredentialRegistryRequest
import androidx.credentials.registry.provider.RegisterCredentialsException
import androidx.credentials.registry.provider.RegistryManager
import androidx.credentials.registry.provider.digitalcredentials.DigitalCredentialEntry
import androidx.credentials.registry.provider.digitalcredentials.VerificationEntryDisplayProperties
import androidx.credentials.registry.provider.digitalcredentials.VerificationFieldDisplayProperties
import engine.vp.Dcql
import engine.vp.Held
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

/** The phone's credential service, as far as this wallet speaks to it. Each says whether the service did it. */
interface Service {
    /** Takes [entries] in place of all it was given before. */
    suspend fun register(entries: List<DigitalCredentialEntry>): Boolean
    suspend fun clear(): Boolean
}

/** The service of this phone, if it has one. */
class PhoneService(context: Context) : Service {
    private val manager = RegistryManager.create(context)

    override suspend fun register(entries: List<DigitalCredentialEntry>): Boolean = try {
        manager.registerCredentials(OpenId4VpRegistry(entries, "ids"))
        true
    } catch (_: RegisterCredentialsException) {
        false
    }

    override suspend fun clear(): Boolean = try {
        manager.clearCredentialRegistry(ClearCredentialRegistryRequest(isDeleteAll = true))
        true
    } catch (_: ClearCredentialRegistryException) {
        false
    }
}

/**
 * What the phone's credential service is told, so that it can offer this wallet to a page: for each ID its type, the names of
 * its claims and a random number. It is told no value. If the phone ends the app, the service keeps its entries until the
 * next start takes them back, and a request in between is refused.
 */
class Registry(private val context: Context, private val service: Service = PhoneService(context)) {
    private val kept = context.getSharedPreferences("registry", Context.MODE_PRIVATE)
    private val turn = Mutex()

    /**
     * The ID each entry of the service stands for, by the entry's number. They are kept in this app's own files, because the
     * service outlives its process.
     */
    var ids: Map<String, String>
        get() = kept.all.mapValues { it.value as String }
        private set(ids) {
            kept.edit().clear().apply { ids.forEach(::putString) }.commit()
        }

    /** Tells the service about [held], in place of all it was told before. False if it did not take it. */
    suspend fun offer(held: List<Held>): Boolean {
        if (held.isEmpty()) return clear()
        return turn.withLock {
            val entries = held.map(::entry)
            service.register(entries).also { if (it) ids = entries.map(DigitalCredentialEntry::id).zip(held.map(Held::ref)).toMap() }
        }
    }

    /** Takes back all it was told. The numbers count no longer, whatever the service does. */
    suspend fun clear(): Boolean = turn.withLock {
        ids = emptyMap()
        service.clear()
    }

    private fun entry(held: Held): DigitalCredentialEntry = UUID.randomUUID().toString().let { id ->
        val shown = setOf(VerificationEntryDisplayProperties(Words.type(held.type), context.getString(R.string.app_name), icon))
        if (held.format == Dcql.MDOC) {
            MdocEntry(held.type, held.names.map { (space, name) -> MdocField(space, name, null, label(name)) }, shown, id)
        } else {
            SdJwtEntry(held.type, held.names.map { SdJwtClaim(it, null, label(it.last())) }, shown, id)
        }
    }

    private fun label(name: String) = setOf(VerificationFieldDisplayProperties(Words.name(name)))
    private val icon: Bitmap by lazy { context.getDrawable(R.drawable.icon)!!.toBitmap(40, 40) }
}
