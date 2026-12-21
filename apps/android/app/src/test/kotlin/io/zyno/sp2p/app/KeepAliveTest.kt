// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import io.zyno.sp2p.app.keepalive.NotificationModel
import io.zyno.sp2p.app.keepalive.NotificationThrottle
import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.TransferUi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class KeepAliveTest {
    private fun t(status: Status, kind: Kind = Kind.Receive) = TransferUi(kind, status)

    @Test
    fun holdsOnlyWhileConnectingOrMoving() {
        val held = setOf(Status.Connecting, Status.Approval, Status.Relay, Status.Transferring)
        for (s in Status.entries) {
            assertEquals(s in held, t(s).holdKeepAlive, "$s")
        }
    }

    @Test
    fun neverHoldsWhileWaitingForAReceiverOrAfterATerminalState() {
        for (s in listOf(Status.Preparing, Status.Waiting, Status.Done, Status.Failed, Status.Cancelled)) {
            assertFalse(t(s, Kind.Send).holdKeepAlive, "$s")
        }
    }

    @Test
    fun notificationShowsProgressOnlyWhenTheTotalIsKnown() {
        val m = NotificationModel.of(TransferUi(Kind.Receive, Status.Transferring, name = "a.bin", done = 50, total = 200))
        assertEquals("Receiving a.bin", m.title)
        assertEquals(25, m.progress)
        assertEquals(100, m.max)
        val unknown = NotificationModel.of(TransferUi(Kind.Send, Status.Transferring, done = 5))
        assertEquals(0, unknown.max)
        assertEquals("Sending", unknown.title)
        assertEquals("Connecting…", NotificationModel.of(t(Status.Connecting)).text)
        assertEquals("Waiting for your approval", NotificationModel.of(t(Status.Approval)).text)
    }

    @Test
    fun throttlePostsAtMostOncePerSecondButAlwaysOnAStatusChange() {
        val th = NotificationThrottle(1_000)
        assertTrue(th.shouldPost(0, Status.Transferring))
        assertFalse(th.shouldPost(100, Status.Transferring))
        assertFalse(th.shouldPost(999, Status.Transferring))
        assertTrue(th.shouldPost(1_000, Status.Transferring))
        assertTrue(th.shouldPost(1_100, Status.Relay))
        assertFalse(th.shouldPost(1_200, Status.Relay))
    }
}
