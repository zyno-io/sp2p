// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

import io.zyno.sp2p.app.storage.DownloadsStore
import io.zyno.sp2p.app.storage.PendingAction
import io.zyno.sp2p.app.storage.PendingDownload
import io.zyno.sp2p.app.storage.PendingPolicy
import io.zyno.sp2p.core.Sp2pEvent

/** One single-file receive into MediaStore: owns the pending item's fate. */
class DownloadSession(private val store: DownloadsStore, private val item: PendingDownload) {
    private val policy = PendingPolicy()

    /** Publishes or deletes the item on a terminal event; may turn a Complete into a Failed. */
    fun onEvent(e: Sp2pEvent): Sp2pEvent {
        val status = when (e) {
            is Sp2pEvent.Complete -> Status.Done
            is Sp2pEvent.Failed -> if (e.code == "cancelled") Status.Cancelled else Status.Failed
            else -> return e
        }
        when (policy.settle(status)) {
            PendingAction.Publish -> try {
                store.publish(item.uri)
            } catch (x: Exception) {
                if (policy.publishFailed() == PendingAction.Discard) store.discard(item.uri)
                return Sp2pEvent.Failed("storage", "Couldn't save the file to Downloads.", x.message.orEmpty())
            }
            PendingAction.Discard -> store.discard(item.uri)
            PendingAction.None -> Unit
        }
        return e
    }

    /** The owner went away before any terminal event. */
    fun abandon() {
        if (policy.abandon() == PendingAction.Discard) store.discard(item.uri)
    }

    fun markSaved(t: TransferUi): TransferUi =
        if (t.status != Status.Done) t
        else t.copy(savedUri = item.uri.toString(), savedWhere = "Downloads › ${item.displayName}", savedMime = item.mime)
}
