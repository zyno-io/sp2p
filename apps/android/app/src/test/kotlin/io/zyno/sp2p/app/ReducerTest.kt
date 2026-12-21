// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.TransferUi
import io.zyno.sp2p.app.state.reduce
import io.zyno.sp2p.core.Sp2pEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ReducerTest {
    private fun send() = TransferUi(Kind.Send, Status.Preparing)
    private fun recv() = TransferUi(Kind.Receive, Status.Connecting)

    @Test
    fun sendWalksFromLinkToDone() {
        var t = send()
        t = t.reduce(Sp2pEvent.LinkReady("https://sp2p.io/r#x", "x")).reduce(Sp2pEvent.LinkExpiry(5))
        assertEquals(Status.Waiting, t.status)
        assertFalse(t.keepScreenOn)
        t = t.reduce(Sp2pEvent.Peer("browser")).reduce(Sp2pEvent.VerifyCode("a3f81c07"))
        assertEquals(Status.Connecting, t.status)
        assertTrue(t.keepScreenOn)
        t = t.reduce(Sp2pEvent.Connection("tcp", "selected", true, "")).reduce(Sp2pEvent.Progress(10, 100))
        assertEquals(Status.Transferring, t.status)
        assertTrue(t.relayed)
        assertEquals("tcp", t.method)
        t = t.reduce(Sp2pEvent.Complete(100, 2_000, ""))
        assertEquals(Status.Done, t.status)
        assertEquals(100, t.total)
    }

    @Test
    fun rearmReturnsToWaitingAndClearsPeer() {
        val t = send().reduce(Sp2pEvent.LinkReady("u", "c")).reduce(Sp2pEvent.Peer("app"))
            .reduce(Sp2pEvent.VerifyCode("1")).reduce(Sp2pEvent.Rearm("peer_left", 1, 3))
        assertEquals(Status.Waiting, t.status)
        assertEquals("", t.verifyCode)
        assertEquals(1L, t.rearm?.attempt)
    }

    @Test
    fun relayAndApprovalPrompts() {
        var t = recv().reduce(Sp2pEvent.RelayPrompt)
        assertEquals(Status.Relay, t.status)
        t = t.reduce(Sp2pEvent.RelayPromptClosed)
        assertEquals(Status.Connecting, t.status)
        t = t.reduce(Sp2pEvent.ApprovalNeeded("a.tar", -1, false, 1))
        assertEquals(Status.Approval, t.status)
        assertEquals(-1L, t.approval?.size)
        t = t.reduce(Sp2pEvent.Progress(1, 2))
        assertNull(t.approval)
    }

    @Test
    fun failureKeepsMessageAndDetailAndCancelIsQuiet() {
        val f = recv().reduce(Sp2pEvent.Failed("wrong_code", "The code doesn't match. Check the link.", "key confirmation"))
        assertEquals(Status.Failed, f.status)
        assertEquals("The code doesn't match. Check the link.", f.errorMessage)
        assertEquals("key confirmation", f.errorDetail)
        val c = recv().reduce(Sp2pEvent.Failed("cancelled", "Cancelled.", ""))
        assertEquals(Status.Cancelled, c.status)
        assertEquals("", c.errorMessage)
    }

    @Test
    fun finishedTransfersIgnoreLateEvents() {
        val done = recv().reduce(Sp2pEvent.Complete(1, 1, "/x"))
        assertEquals(done, done.reduce(Sp2pEvent.Progress(0, 1)))
    }
}
