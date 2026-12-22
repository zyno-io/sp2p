// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.Step
import io.zyno.sp2p.app.state.TransferUi
import io.zyno.sp2p.app.state.reduce
import io.zyno.sp2p.app.ui.StepStatus
import io.zyno.sp2p.app.ui.StepText
import io.zyno.sp2p.core.Sp2pEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ReducerTest {
    private fun TransferUi.reduce(e: Sp2pEvent) = reduce(e, 0)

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

    @Test
    fun sendStepsFollowTheCore() {
        var t = send().reduce(Sp2pEvent.Phase("connecting"))
        assertEquals(Step.Server, t.step)
        t = t.reduce(Sp2pEvent.Phase("registered"))
        assertEquals(Step.Peer, t.step)
        t = t.reduce(Sp2pEvent.Peer("browser")).reduce(Sp2pEvent.Phase("key_exchange"))
        assertEquals(Step.Keys, t.step)
        t = t.reduce(Sp2pEvent.VerifyCode("a3f81c07")).reduce(Sp2pEvent.Phase("p2p_connecting"))
        assertEquals(Step.Route, t.step)
        t = t.reduce(Sp2pEvent.Connection("tcp", "trying", false, ""))
            .reduce(Sp2pEvent.Connection("webrtc", "trying", false, ""))
        assertEquals("Trying TCP and WebRTC", StepText.detail(Step.Route, t, StepStatus.Active))
        t = t.reduce(Sp2pEvent.Connection("tcp", "failed", false, "x"))
        assertEquals("TCP failed · Trying WebRTC", StepText.detail(Step.Route, t, StepStatus.Active))
        t = t.reduce(Sp2pEvent.Connection("webrtc", "selected", true, "")).reduce(Sp2pEvent.Phase("p2p_connected"))
        assertEquals(Step.Data, t.step)
        assertEquals("Connected through a relay", StepText.title(Step.Route, t, StepStatus.Done))
        t = t.reduce(Sp2pEvent.Progress(10, 10))
        assertEquals("Waiting for the receiver to verify", StepText.title(Step.Data, t, StepStatus.Active))
    }

    @Test
    fun receiverJoinsAfterReachingTheServer() {
        var t = recv().reduce(Sp2pEvent.Phase("connecting"))
            .reduce(Sp2pEvent.Phase("key_exchange")) // sent before the session is joined
        assertEquals(Step.Peer, t.step)
        t = t.reduce(Sp2pEvent.Peer("cli"))
        assertEquals(Step.Keys, t.step)
    }

    @Test
    fun rearmGoesBackToWaiting() {
        val t = TransferUi(Kind.Send, Status.Connecting)
            .reduce(Sp2pEvent.VerifyCode("a3f81c07"))
            .reduce(Sp2pEvent.Connection("tcp", "failed", false, ""))
            .reduce(Sp2pEvent.Rearm("x", 1, 5))
            .reduce(Sp2pEvent.Phase("registered"))
        assertEquals(Status.Waiting, t.status)
        assertEquals(Step.Peer, t.step)
        assertTrue(t.attempts.isEmpty())
    }

    @Test
    fun failureMarksTheStepItHappenedIn() {
        val t = recv().reduce(Sp2pEvent.Phase("p2p_connecting"))
            .reduce(Sp2pEvent.Failed("p2p_failed", "Couldn't connect.", ""))
        assertEquals(StepStatus.Done, StepText.state(Step.Keys, t))
        assertEquals(StepStatus.Failed, StepText.state(Step.Route, t))
        assertEquals(StepStatus.Pending, StepText.state(Step.Data, t))
    }

    @Test
    fun speedAndTimeLeftFollowRecentProgress() {
        val start = 1_000_000L
        var t = recv().reduce(Sp2pEvent.Progress(0, 10_000), start)
        assertNull(t.secondsLeft)
        for (i in 1..10) { // 100 B/s
            t = t.reduce(Sp2pEvent.Progress(i * 100L, 10_000), start + i * 1_000L)
        }
        assertEquals(100.0, t.rate.bytesPerSecond!!, 0.01)
        assertEquals(90L, t.secondsLeft)
        for (i in 1..6) { // then 1000 B/s: the old speed leaves the window
            t = t.reduce(Sp2pEvent.Progress(1_000 + i * 1_000L, 10_000), start + 10_000 + i * 1_000L)
        }
        assertEquals(1_000.0, t.rate.bytesPerSecond!!, 0.01)
        assertEquals(3L, t.secondsLeft)
    }

    @Test
    fun theFirstPhaseMeansTheCoreHasStarted() {
        val t = send().copy(started = false)
        assertTrue(t.reduce(Sp2pEvent.Phase("connecting")).started)
    }
}
