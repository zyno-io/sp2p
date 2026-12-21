// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.storage.PendingAction
import io.zyno.sp2p.app.storage.PendingPolicy
import io.zyno.sp2p.app.storage.SaveTarget
import io.zyno.sp2p.app.storage.chooseSaveTarget
import kotlin.test.Test
import kotlin.test.assertEquals

class SavePolicyTest {
    @Test
    fun singleFileGoesToDownloadsEverythingElseToAppStorage() {
        assertEquals(SaveTarget.Downloads, chooseSaveTarget(previewKnown = true, isFolder = false))
        assertEquals(SaveTarget.AppStorage, chooseSaveTarget(previewKnown = true, isFolder = true))
        // Without a preview a folder can't be ruled out, and the core rejects a folder written to a descriptor.
        assertEquals(SaveTarget.AppStorage, chooseSaveTarget(previewKnown = false, isFolder = false))
    }

    @Test
    fun successPublishesOnce() {
        val p = PendingPolicy()
        assertEquals(PendingAction.None, p.settle(Status.Transferring))
        assertEquals(PendingAction.Publish, p.settle(Status.Done))
        assertEquals(PendingAction.None, p.settle(Status.Done))
        assertEquals(PendingAction.None, p.abandon())
    }

    @Test
    fun failureAndCancelDiscardOnce() {
        for (s in listOf(Status.Failed, Status.Cancelled)) {
            val p = PendingPolicy()
            assertEquals(PendingAction.Discard, p.settle(s))
            assertEquals(PendingAction.None, p.settle(Status.Done))
        }
    }

    @Test
    fun abandonedBeforeAnyTerminalEventDiscards() {
        val p = PendingPolicy()
        assertEquals(PendingAction.None, p.settle(Status.Connecting))
        assertEquals(PendingAction.Discard, p.abandon())
        assertEquals(PendingAction.None, p.abandon())
    }

    @Test
    fun aFailedPublishDiscards() {
        val p = PendingPolicy()
        assertEquals(PendingAction.Publish, p.settle(Status.Done))
        assertEquals(PendingAction.Discard, p.publishFailed())
        assertEquals(PendingAction.None, p.publishFailed())
        assertEquals(PendingAction.None, p.abandon())
    }

    @Test
    fun publishFailedWithoutAPublishDoesNothing() {
        val p = PendingPolicy()
        assertEquals(PendingAction.None, p.publishFailed())
        assertEquals(PendingAction.Discard, p.settle(Status.Failed))
        assertEquals(PendingAction.None, p.publishFailed())
    }
}
