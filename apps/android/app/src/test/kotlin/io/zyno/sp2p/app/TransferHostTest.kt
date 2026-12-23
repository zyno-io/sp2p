// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import android.app.Application
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewmodel.CreationExtras
import androidx.test.core.app.ApplicationProvider
import android.net.Uri
import io.zyno.sp2p.app.state.AppViewModel
import io.zyno.sp2p.app.storage.DownloadsStore
import io.zyno.sp2p.app.storage.PendingDownload
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import io.zyno.sp2p.app.state.Kind
import io.zyno.sp2p.app.state.Status
import io.zyno.sp2p.app.state.TransferHost
import io.zyno.sp2p.app.state.TransferUi
import io.zyno.sp2p.app.state.UiState
import io.zyno.sp2p.core.Sp2pEvent
import io.zyno.sp2p.core.Sp2pTransfer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.reflect.KClass
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TransferHostTest {
    private class FakeTransfer : Sp2pTransfer {
        val flow = MutableSharedFlow<Sp2pEvent>(replay = 16, extraBufferCapacity = 16)
        override val events: Flow<Sp2pEvent> get() = flow

        @Volatile
        var cancelled = false

        override fun cancel() {
            cancelled = true
            flow.tryEmit(Sp2pEvent.Failed("cancelled", "", ""))
        }

        override fun answerRelay(allow: Boolean) = Unit
        override fun approve(allow: Boolean) = Unit
    }

    private val app: Application get() = ApplicationProvider.getApplicationContext()

    private fun host(held: MutableList<Boolean>) = TransferHost(
        app,
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        keepAlive = { held += it?.holdKeepAlive == true },
    )

    @Test
    fun clearingTheViewModelDoesNotCancelTheTransfer() {
        val held = mutableListOf<Boolean>()
        val host = host(held)
        val fake = FakeTransfer()
        host.begin(TransferUi(Kind.Receive, Status.Connecting))
        host.attach(fake)
        fake.flow.tryEmit(Sp2pEvent.Progress(10, 100))

        val store = ViewModelStore()
        val vm = ViewModelProvider(
            store,
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: KClass<T>, extras: CreationExtras): T =
                    AppViewModel(app, host) as T
            },
        )[AppViewModel::class.java]
        assertIs<UiState.Transfer>(vm.ui.value)
        store.clear() // the activity went away (Back, or swiped from Recents)

        assertFalse(fake.cancelled)
        assertEquals(Status.Transferring, host.state.value?.status)
        assertTrue(held.last())

        // A new ViewModel reattaches to the live transfer.
        val vm2 = AppViewModel(app, host)
        assertEquals(Status.Transferring, (vm2.ui.value as UiState.Transfer).transfer.status)
    }

    @Test
    fun terminalStateReleasesTheKeepAlive() {
        val held = mutableListOf<Boolean>()
        val host = host(held)
        val fake = FakeTransfer()
        host.begin(TransferUi(Kind.Receive, Status.Connecting))
        host.attach(fake)
        fake.flow.tryEmit(Sp2pEvent.Progress(10, 100))
        assertTrue(held.last())
        fake.flow.tryEmit(Sp2pEvent.Failed("network", "x", ""))
        assertEquals(Status.Failed, host.state.value?.status)
        assertFalse(held.last())
        host.dismiss()
        assertNull(host.state.value)
    }

    @Test
    fun timeoutCancelsWithAnError() {
        val host = host(mutableListOf())
        val fake = FakeTransfer()
        host.begin(TransferUi(Kind.Receive, Status.Connecting))
        host.attach(fake)
        host.onTimeout()
        assertTrue(fake.cancelled)
        fake.flow.tryEmit(Sp2pEvent.Failed("cancelled", "", ""))
        assertEquals(Status.Failed, host.state.value?.status)
    }

    @Test
    fun cancelBeforeTheCoreStartedShowsCancelled() {
        val host = host(mutableListOf())
        host.begin(TransferUi(Kind.Receive, Status.Connecting))
        host.cancel()
        assertEquals(Status.Cancelled, host.state.value?.status)
    }

    // ─── Core start window ───────────────────────────────────

    private class FakeDownloads(resolver: android.content.ContentResolver, val gate: CountDownLatch? = null) : DownloadsStore(resolver) {
        val discarded = CopyOnWriteArrayList<Uri>()
        val published = CopyOnWriteArrayList<Uri>()
        val entered = CountDownLatch(1)
        override fun purgePending() = Unit
        override fun create(name: String): PendingDownload {
            entered.countDown()
            gate?.await(5, TimeUnit.SECONDS)
            // No real descriptor under Robolectric; the host's close of an unhanded fd is best effort.
            return PendingDownload(Uri.parse("content://media/external/downloads/7"), name, "application/octet-stream", -1)
        }
        override fun discard(uri: Uri) { discarded += uri }
        override fun publish(uri: Uri) { published += uri }
    }

    private fun waitFor(what: String, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + 5_000
        while (!cond()) {
            if (System.currentTimeMillis() > end) error("timed out: $what")
            Thread.sleep(10)
        }
    }

    private val file = TransferHost.ReceiveSpec("a.bin", 100, false, 1)

    @Test
    fun cancelDuringTheBlockingCoreStartCancelsTheTransferAndDiscardsTheItem() {
        val downloads = FakeDownloads(app.contentResolver)
        val host = TransferHost(
            app, scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined), keepAlive = {}, downloads = downloads,
        )
        val fake = FakeTransfer()
        val inCore = CountDownLatch(1)
        val release = CountDownLatch(1)
        host.receive(file, startFd = {
            inCore.countDown()
            release.await(5, TimeUnit.SECONDS)
            fake
        }, startDir = { error("unexpected") })
        assertTrue(inCore.await(5, TimeUnit.SECONDS))
        host.cancel()
        assertEquals(Status.Cancelled, host.state.value?.status)
        release.countDown()
        host.awaitStart()
        waitFor("transfer cancelled") { fake.cancelled }
        waitFor("pending item discarded") { downloads.discarded.isNotEmpty() }
        assertTrue(downloads.published.isEmpty())
        assertEquals(Status.Cancelled, host.state.value?.status)
    }

    @Test
    fun aStaleStartNeverOverwritesANewerTransfer() {
        val host = host(mutableListOf())
        val stale = FakeTransfer()
        val old = host.begin(TransferUi(Kind.Receive, Status.Connecting, name = "old"))
        host.begin(TransferUi(Kind.Receive, Status.Connecting, name = "new"))
        host.attach(stale, null, old)
        assertTrue(stale.cancelled)
        assertEquals("new", host.state.value?.name)
        assertEquals(Status.Connecting, host.state.value?.status)
    }

    @Test
    fun cancelDuringCreateClosesAndDiscardsTheItem() {
        val gate = CountDownLatch(1)
        val downloads = FakeDownloads(app.contentResolver, gate)
        val host = TransferHost(
            app, scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined), keepAlive = {}, downloads = downloads,
        )
        host.receive(file, startFd = { error("core must not start") }, startDir = { error("unexpected") })
        assertTrue(downloads.entered.await(5, TimeUnit.SECONDS))
        host.cancel()
        gate.countDown()
        host.awaitStart()
        waitFor("pending item discarded") { downloads.discarded.isNotEmpty() }
        assertEquals(Status.Cancelled, host.state.value?.status)
    }

    // ─── Prompt races ────────────────────────────────────────

    @Test
    fun approveDoesNotOverwriteATerminalState() {
        val host = host(mutableListOf())
        val fake = FakeTransfer()
        host.begin(TransferUi(Kind.Receive, Status.Connecting))
        host.attach(fake)
        fake.flow.tryEmit(Sp2pEvent.ApprovalNeeded("a", 1, false, 1))
        assertEquals(Status.Approval, host.state.value?.status)
        fake.flow.tryEmit(Sp2pEvent.Failed("network", "x", ""))
        host.approve(true)
        host.answerRelay(true)
        assertEquals(Status.Failed, host.state.value?.status)
    }

    @Test
    fun approveMovesOnFromTheApprovalPrompt() {
        val host = host(mutableListOf())
        val fake = FakeTransfer()
        host.begin(TransferUi(Kind.Receive, Status.Connecting))
        host.attach(fake)
        fake.flow.tryEmit(Sp2pEvent.ApprovalNeeded("a", 1, false, 1))
        host.approve(true)
        assertEquals(Status.Connecting, host.state.value?.status)
    }

    @Test
    fun cancelDoesNotOverrideATerminalState() {
        val host = host(mutableListOf())
        host.begin(TransferUi(Kind.Receive, Status.Done))
        host.cancel()
        assertEquals(Status.Done, host.state.value?.status)
    }

    @Test
    fun aShareOverAFinishedCardReplacesIt() {
        val host = host(mutableListOf())
        host.begin(TransferUi(Kind.Receive, Status.Done, savedUri = "content://x"))
        val vm = AppViewModel(app, host)
        vm.startSend(listOf(Uri.parse("content://nope/1")))
        host.awaitStart()
        // The old Done card is gone; the (unreadable) share shows its own result instead.
        assertEquals("", host.state.value?.savedUri)
        assertEquals(Kind.Send, host.state.value?.kind)
    }

    @Test
    fun unreadableFileFailsBeforeTheCoreStarts() {
        val host = host(mutableListOf())
        host.startSend(listOf(Uri.parse("content://missing.provider/file")))
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (host.state.value?.status != Status.Failed && System.nanoTime() < deadline) Thread.sleep(20)
        val t = host.state.value!!
        assertEquals(Status.Failed, t.status)
        assertFalse(t.started, "the card must not blame the server connection")
    }
}
