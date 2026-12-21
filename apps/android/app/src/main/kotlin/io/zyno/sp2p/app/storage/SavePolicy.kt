// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.storage

import io.zyno.sp2p.app.state.Status

/** Where a receive is written. */
enum class SaveTarget { Downloads, AppStorage }

/**
 * A single file goes to MediaStore Downloads through a descriptor. The core
 * rejects a folder written to a descriptor, so a folder, or anything we can't
 * tell (no preview), goes to app storage; folders are exported afterwards.
 */
fun chooseSaveTarget(previewKnown: Boolean, isFolder: Boolean): SaveTarget =
    if (previewKnown && !isFolder) SaveTarget.Downloads else SaveTarget.AppStorage

/** What to do with the pending MediaStore item. */
enum class PendingAction { None, Publish, Discard }

/**
 * Decides the fate of one IS_PENDING item. The first terminal status settles
 * it exactly once: done publishes (clears IS_PENDING), failed or cancelled
 * discards (deletes the row and its file). Anything else, or a repeat, does
 * nothing. [abandon] covers the owner going away before any terminal event.
 */
class PendingPolicy {
    private var settled = false
    private var publishing = false
    private var discarded = false

    fun settle(status: Status): PendingAction {
        val action = when (status) {
            Status.Done -> PendingAction.Publish
            Status.Failed, Status.Cancelled -> PendingAction.Discard
            else -> return PendingAction.None
        }
        if (settled) return PendingAction.None
        settled = true
        if (action == PendingAction.Publish) publishing = true else discarded = true
        return action
    }

    fun abandon(): PendingAction {
        if (settled) return PendingAction.None
        settled = true
        discarded = true
        return PendingAction.Discard
    }

    /** The publish itself failed: discard instead, once. */
    fun publishFailed(): PendingAction {
        if (!publishing || discarded) return PendingAction.None
        discarded = true
        return PendingAction.Discard
    }
}
