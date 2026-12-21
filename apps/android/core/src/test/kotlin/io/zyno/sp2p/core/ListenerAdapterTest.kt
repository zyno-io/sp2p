// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Pure-Kotlin mapping tests. The gomobile AAR holds Android .so files only, so
 * nothing here may touch Appcore or the Go-backed classes (they cannot load on
 * the JVM); the Listener interface itself is plain Java and loads fine.
 */
class ListenerAdapterTest {
    private val events = mutableListOf<Sp2pEvent>()
    private val adapter = ListenerAdapter { events += it }

    @Test
    fun mapsEveryCallbackInOrder() {
        adapter.onPhase("connecting")
        adapter.onLink("https://sp2p.io/r#abc", "abc")
        adapter.onLinkExpiry(1_700_000_000_000)
        adapter.onSignaling("reconnecting")
        adapter.onPeer("browser")
        adapter.onVerifyCode("a3f81c07")
        adapter.onConnection("tcp", "selected", false, "")
        adapter.onMetadata("a.txt", 12, false, 1)
        adapter.onApprovalNeeded("b.tar", -1, false, 1)
        adapter.onProgress(5, 12)
        adapter.onRelayPrompt()
        adapter.onRelayPromptClosed()
        adapter.onRearm("peer_left", 1, 3)
        adapter.onUpdateAvailable("1.2.3")
        adapter.onComplete(12, 340, "/x/a.txt")
        assertEquals(
            listOf(
                Sp2pEvent.Phase("connecting"),
                Sp2pEvent.LinkReady("https://sp2p.io/r#abc", "abc"),
                Sp2pEvent.LinkExpiry(1_700_000_000_000),
                Sp2pEvent.Signaling("reconnecting"),
                Sp2pEvent.Peer("browser"),
                Sp2pEvent.VerifyCode("a3f81c07"),
                Sp2pEvent.Connection("tcp", "selected", false, ""),
                Sp2pEvent.Metadata("a.txt", 12, false, 1),
                Sp2pEvent.ApprovalNeeded("b.tar", -1, false, 1),
                Sp2pEvent.Progress(5, 12),
                Sp2pEvent.RelayPrompt,
                Sp2pEvent.RelayPromptClosed,
                Sp2pEvent.Rearm("peer_left", 1, 3),
                Sp2pEvent.UpdateAvailable("1.2.3"),
                Sp2pEvent.Complete(12, 340, "/x/a.txt"),
            ),
            events,
        )
    }

    @Test
    fun errorKeepsMessageAndDetailSeparate() {
        adapter.onError("wrong_code", "The code doesn't match. Check the link.", "key confirmation failed")
        assertEquals(
            Sp2pEvent.Failed("wrong_code", "The code doesn't match. Check the link.", "key confirmation failed"),
            events.single(),
        )
    }

    @Test
    fun streamBuffersBeforeCollectionAndClosesAfterFinalEvent() = kotlinx.coroutines.test.runTest {
        var finished = 0
        val stream = EventStream { finished++ }
        val a = ListenerAdapter(stream::emit)
        a.onProgress(1, 2) // before anyone collects
        a.onError("network", "Network problem. Check your connection.", "dial tcp")
        a.onProgress(2, 2) // never delivered after the final callback by the core; must not break the stream
        val got = mutableListOf<Sp2pEvent>()
        stream.flow.collect { got += it }
        assertEquals(listOf(Sp2pEvent.Progress(1, 2), Sp2pEvent.Failed("network", "Network problem. Check your connection.", "dial tcp")), got)
        assertEquals(1, finished)
    }

    @Test
    fun exceptionCarriesUserMessage() {
        val e = Sp2pException("link_expired", "This link has expired or was closed.", "session not found")
        assertEquals("This link has expired or was closed.", e.message)
        assertTrue(e.detail.isNotEmpty())
    }
}
