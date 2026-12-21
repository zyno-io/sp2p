// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.zyno.sp2p.app.BuildConfig
import io.zyno.sp2p.app.ui.Actions
import io.zyno.sp2p.core.Sp2pException
import io.zyno.sp2p.core.Sp2pLink
import io.zyno.sp2p.core.Sp2pPreview
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/**
 * The screen's state holder. A link under review (home, preview) lives here;
 * a transfer lives in the process-scoped [TransferHost], which this only
 * observes and forwards actions to. Clearing the ViewModel never stops a
 * transfer. Pickers are launched by the activity (see MainActivity).
 */
class AppViewModel(app: Application, private val host: TransferHost) : AndroidViewModel(app), Actions {
    constructor(app: Application) : this(app, TransferHost.get(app))

    private val local = MutableStateFlow<UiState>(UiState.Home())

    /** A transfer, if the host has one (also after the activity was recreated), else the local screen. */
    val ui: StateFlow<UiState> = combine(local, host.state, ::merge)
        .stateIn(viewModelScope, SharingStarted.Eagerly, merge(local.value, host.state.value))

    val info by lazy { AppInfo(BuildConfig.VERSION_NAME, hostOf(host.core.defaultServer)) }

    private var link: Sp2pLink? = null
    private var preview: Sp2pPreview? = null
    private var job: Job? = null

    // Pickers are wired by the activity.
    override fun pickPhotos() = Unit
    override fun pickFiles() = Unit
    override fun exportFolder() = Unit

    // ─── Receive ─────────────────────────────────────────────

    override fun openLink(text: String) {
        host.dismiss() // a finished transfer card must not hide (then drop) the new link; a live one stays
        if (host.busy) return
        job?.cancel()
        val l = try {
            host.core.parseLink(text)
        } catch (e: Sp2pException) {
            local.value = UiState.Home(receiveError = e.message)
            return
        }
        link = l
        preview = null
        fetchPreview(l)
    }

    private fun fetchPreview(l: Sp2pLink) {
        val base = LinkUi(LinkStatus.Loading, l.host, l.isDefaultServer, l.postQuantum)
        local.value = UiState.Link(base)
        job?.cancel()
        job = viewModelScope.launch {
            try {
                val p = host.core.fetchPreview(l)
                preview = p
                local.value = UiState.Link(
                    base.copy(
                        status = LinkStatus.Ready, name = p.name.ifEmpty { "Incoming transfer" },
                        size = p.size, isFolder = p.isFolder, fileCount = p.fileCount,
                        saveTo = if (p.isFolder) SAVE_TO_APP else SAVE_TO_DOWNLOADS,
                    ),
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Sp2pException) {
                // A cancelled fetch must never repaint the screen the user moved on to.
                currentCoroutineContext().ensureActive()
                // The sender may still be reachable: let the user retry or accept anyway.
                val soft = e.code in SOFT_PREVIEW_CODES
                local.value = UiState.Link(
                    base.copy(
                        status = if (soft) LinkStatus.Unavailable else LinkStatus.Invalid,
                        errorMessage = e.message, errorDetail = e.detail, saveTo = SAVE_TO_UNKNOWN,
                    ),
                )
            }
        }
    }

    override fun retryPreview() {
        link?.let(::fetchPreview)
    }

    override fun declineLink() {
        job?.cancel()
        link = null
        preview = null
        local.value = UiState.Home()
    }

    override fun acceptLink() {
        val l = link ?: return
        job?.cancel()
        host.startReceive(l, preview)
        // The link is the host's now; if the user dismisses the result, they land on home.
        link = null
        preview = null
        local.value = UiState.Home()
    }

    // ─── Send, shared ────────────────────────────────────────

    fun startSend(uris: List<Uri>) {
        if (uris.isEmpty()) return
        host.dismiss()
        if (host.busy) return
        job?.cancel()
        host.startSend(uris)
    }

    override fun cancel() = host.cancel()

    override fun approve(allow: Boolean) = host.approve(allow)

    override fun answerRelay(allow: Boolean) = host.answerRelay(allow)

    override fun dismiss() {
        job?.cancel()
        host.dismiss()
        link = null
        preview = null
        local.value = UiState.Home()
    }

    fun exportTo(tree: Uri?) {
        if (tree != null) host.exportTo(tree)
    }

    override fun cancelExport() = host.cancelExport()

    private companion object {
        val SOFT_PREVIEW_CODES = setOf("sender_offline", "preview_unavailable", "network")

        fun merge(local: UiState, transfer: TransferUi?): UiState =
            if (transfer != null) UiState.Transfer(transfer) else local

        fun hostOf(url: String) = url.substringAfter("://").trimEnd('/')
    }
}
