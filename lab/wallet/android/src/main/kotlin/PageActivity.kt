// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.credentials.DigitalCredential
import androidx.credentials.ExperimentalDigitalCredentialApi
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetDigitalCredentialOption
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.credentials.registry.provider.selectedCredentialSet
import androidx.credentials.registry.provider.selectedEntryId
import engine.Refused

/** The numbers of the entries the person picked. The service may name them one by one, as a set, or both ways. */
val ProviderGetCredentialRequest.picked: Set<String>
    get() = (selectedCredentialSet?.credentials.orEmpty().map { it.credentialId } + listOfNotNull(selectedEntryId)).toSet()

/**
 * A web page asks through the phone's credential service. The service starts this activity and hands its result back to the
 * browser. A request counts only from that service, for an entry this wallet gave it, and only from the browser this wallet knows.
 */
@OptIn(ExperimentalDigitalCredentialApi::class)
class PageActivity : RequestActivity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        // However this ends, the page gets the same cancellation without a reason, unless the person shares.
        setResult(RESULT_OK, Intent().also { PendingIntentHandler.setGetCredentialException(it, GetCredentialCancellationException()) })
        val asked = try {
            asked()
        } catch (e: Refused) {
            return show(Screen.Refusal(e.code, null))
        }
        begin(asked.picked) { openForPage(asked.origin, asked.request) }
    }

    /** The page's origin, in the browser's word, the call it made, and the IDs the person picked for it. */
    private class Asked(val origin: String, val request: String, val picked: Set<String>)

    private fun asked(): Asked {
        val service = wallet.callers.service
        val signed = service.certificates.any {
            packageManager.hasSigningCertificate(service.name, bytes(it), PackageManager.CERT_INPUT_SHA256)
        }
        // Android names the one who gets the result, so a result that was handed on does not count.
        val handedOn = intent.flags and Intent.FLAG_ACTIVITY_FORWARD_RESULT != 0
        if (callingPackage != service.name || !signed || handedOn) {
            throw Refused("page_caller", "the phone's credential service did not start this")
        }
        val call = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
        val option = call?.credentialOptions?.singleOrNull() as? GetDigitalCredentialOption
            ?: throw Refused("page_request", "the service handed over no request of a page")
        // The service hands back the number of the entry the person picked. Nobody else was told the numbers.
        val picked = wallet.picked(call.picked)
            ?: throw Refused("page_entry", "the service names no entry of this wallet, or another one too")
        val origin = wallet.callers.origin(call.callingAppInfo)
            ?: throw Refused("page_browser", "the caller is not the browser this wallet knows")
        return Asked(origin, option.requestJson, picked)
    }

    override fun show(screen: Screen) {
        val answer = current?.answer
        when {
            answer != null -> {
                setResult(RESULT_OK, Intent().also {
                    PendingIntentHandler.setGetCredentialResponse(it, GetCredentialResponse(DigitalCredential(answer)))
                })
                finish()
            }
            // The page is in front again, and the person knows what they pressed.
            screen is Screen.Over && screen.end == End.DECLINED -> finish()
            else -> super.show(screen)
        }
    }

    override fun leave(next: String?) = finish()

    private fun bytes(certificate: String) = certificate.split(':').map { it.toInt(16).toByte() }.toByteArray()
}
