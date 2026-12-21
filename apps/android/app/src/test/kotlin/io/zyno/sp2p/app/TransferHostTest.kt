// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import android.app.Application
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.viewmodel.CreationExtras
import androidx.test.core.app.ApplicationProvider
import io.zyno.sp2p.app.state.AppViewModel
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
        val flow = MutableSharedFlow<Sp2pEvent>(extraBufferCapacity = 16)
        override val events: Flow<Sp2pEvent> get() = flow

        @Volatile
        var cancelled = false

        override fun cancel() {
            cancelled = true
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
}
