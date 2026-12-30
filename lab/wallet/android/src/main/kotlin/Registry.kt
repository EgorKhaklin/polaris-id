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
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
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
 * its claims and a random number. It is told no value, and nothing at all until the person allows it. If the phone ends the
 * app, the service still has its entries. The next start tells it to forget them, and none of their numbers counts any longer.
 */
class Registry(private val context: Context, private val service: Service = PhoneService(context)) {
    private val kept = context.getSharedPreferences("registry", Context.MODE_PRIVATE)
    private val turn = Mutex()

    /** The person's word that the service may know the IDs. It is held in memory, like the IDs, and is no until they say yes. */
    @Volatile private var allowed = false

    /** Whether the service holds entries of this wallet. */
    @Volatile private var told = false

    /** What the switch shows: on as long as the service knows of an ID, even if the person's word is no by then. */
    val open get() = allowed || told

    /**
     * The ID each entry of the service stands for, by the entry's number. They are kept in this app's own files, because the
     * service outlives its process.
     */
    var ids: Map<String, String>
        get() = kept.all.mapValues { it.value as String }
        private set(ids) {
            kept.edit().clear().apply { ids.forEach(::putString) }.commit()
        }

    /** The person allows it: the service is told about [held], and of every change from then on. */
    suspend fun allow(held: List<Held>): Boolean = inTurn {
        allowed = true
        tell(held)
    }

    /** Tells the service about [held], in place of all it was told before, if the person allows it. False if it did not take it. */
    suspend fun offer(held: List<Held>): Boolean = inTurn { allowed && tell(held) }

    /** The person's word is no again, and the service is to forget all it was told. The numbers count no longer, whatever it does. */
    suspend fun clear(): Boolean = inTurn {
        allowed = false
        forget()
    }

    /** One after the other, and each to its end, even if the screen that asked for it is gone meanwhile. */
    private suspend fun inTurn(step: suspend () -> Boolean) = withContext(NonCancellable) { turn.withLock { step() } }

    private suspend fun tell(held: List<Held>): Boolean {
        if (held.isEmpty()) return forget()
        val entries = held.map(::entry)
        if (!service.register(entries)) return false
        told = true
        ids = entries.map(DigitalCredentialEntry::id).zip(held.map(Held::ref)).toMap()
        return true
    }

    private suspend fun forget(): Boolean {
        ids = emptyMap()
        return service.clear().also { if (it) told = false }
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
