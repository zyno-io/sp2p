// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.zyno.sp2p.app.BuildConfig
import io.zyno.sp2p.app.ui.Actions
import io.zyno.sp2p.core.Sp2pCore
import io.zyno.sp2p.core.Sp2pException
import io.zyno.sp2p.core.Sp2pLink
import io.zyno.sp2p.core.Sp2pPreview
import io.zyno.sp2p.core.Sp2pSendEntry
import io.zyno.sp2p.core.Sp2pTransfer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Drives the UI from the core. One thing at a time: a link being reviewed or
 * one transfer. Pickers are launched by the activity (see MainActivity).
 */
class AppViewModel(app: Application) : AndroidViewModel(app), Actions {
    private val core = Sp2pCore(BuildConfig.VERSION_NAME)
    private val _ui = MutableStateFlow<UiState>(UiState.Home())
    val ui: StateFlow<UiState> = _ui.asStateFlow()
    val info = AppInfo(BuildConfig.VERSION_NAME, hostOf(core.defaultServer))

    private var link: Sp2pLink? = null
    private var preview: Sp2pPreview? = null
    private var transfer: Sp2pTransfer? = null
    private var job: Job? = null

    // Pickers are wired by the activity.
    override fun pickPhotos() = Unit
    override fun pickFiles() = Unit

    /** A new link or share may replace home, a link review, or a finished transfer, never a live one. */
    private fun isBusy(): Boolean {
        val s = _ui.value
        return s is UiState.Transfer && s.transfer.status.let {
            it != Status.Done && it != Status.Failed && it != Status.Cancelled
        }
    }

    // ─── Receive ─────────────────────────────────────────────

    override fun openLink(text: String) {
        if (isBusy()) return
        job?.cancel()
        val l = try {
            core.parseLink(text)
        } catch (e: Sp2pException) {
            _ui.value = UiState.Home(receiveError = e.message)
            return
        }
        link = l
        preview = null
        fetchPreview(l)
    }

    private fun fetchPreview(l: Sp2pLink) {
        val base = LinkUi(LinkStatus.Loading, l.host, l.isDefaultServer, l.postQuantum)
        _ui.value = UiState.Link(base)
        job?.cancel()
        job = viewModelScope.launch {
            try {
                val p = core.fetchPreview(l)
                preview = p
                _ui.value = UiState.Link(
                    base.copy(
                        status = LinkStatus.Ready, name = p.name.ifEmpty { "Incoming transfer" },
                        size = p.size, isFolder = p.isFolder, fileCount = p.fileCount,
                    ),
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Sp2pException) {
                // A cancelled fetch must never repaint the screen the user moved on to.
                currentCoroutineContext().ensureActive()
                // The sender may still be reachable: let the user retry or accept anyway.
                val soft = e.code in SOFT_PREVIEW_CODES
                _ui.value = UiState.Link(
                    base.copy(
                        status = if (soft) LinkStatus.Unavailable else LinkStatus.Invalid,
                        errorMessage = e.message, errorDetail = e.detail,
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
        _ui.value = UiState.Home()
    }

    override fun acceptLink() {
        val l = link ?: return
        val p = preview
        transfer = null
        // TODO(later slice): save through MediaStore (Downloads/Pictures) instead of app storage.
        val dir = File(getApplication<Application>().getExternalFilesDir(null) ?: getApplication<Application>().filesDir, "Received")
        dir.mkdirs()
        val start = TransferUi(
            kind = Kind.Receive, status = Status.Connecting, name = p?.name.orEmpty(),
            size = p?.size ?: -1, isFolder = p?.isFolder ?: false, fileCount = p?.fileCount ?: 0,
        )
        try {
            val t = core.startReceive(l, p, dir)
            _ui.value = UiState.Transfer(start)
            follow(t)
        } catch (e: Sp2pException) {
            _ui.value = UiState.Transfer(start.copy(status = Status.Failed, errorMessage = e.message, errorDetail = e.detail))
        }
    }

    // ─── Send ────────────────────────────────────────────────

    fun startSend(uris: List<Uri>) {
        if (uris.isEmpty() || isBusy()) return
        job?.cancel()
        transfer = null
        _ui.value = UiState.Transfer(
            TransferUi(kind = Kind.Send, status = Status.Preparing, fileCount = uris.size.toLong()),
        )
        job = viewModelScope.launch {
            val resolver = getApplication<Application>().contentResolver
            val entries = mutableListOf<Sp2pSendEntry>()
            try {
                // Open every descriptor now, while the grants are fresh.
                withContext(Dispatchers.IO) { uris.forEach { entries += Sp2pSendEntry.fromUri(resolver, it) } }
                val t = core.startSend(entries)
                _ui.update { s ->
                    val cur = (s as? UiState.Transfer)?.transfer ?: return@update s
                    UiState.Transfer(
                        cur.copy(
                            name = if (entries.size == 1) entries[0].name else "${entries.size} files",
                            size = entries.sumOf { it.size },
                            isFolder = entries.size > 1,
                            fileCount = entries.size.toLong(),
                        ),
                    )
                }
                follow(t)
            } catch (e: CancellationException) {
                entries.forEach { it.release() }
                throw e
            } catch (e: Sp2pException) {
                entries.forEach { it.release() }
                fail(e)
            }
        }
    }

    // ─── Shared ──────────────────────────────────────────────

    private fun follow(t: Sp2pTransfer) {
        transfer = t
        job?.cancel()
        job = viewModelScope.launch {
            t.events.collect { e -> modify { it.reduce(e) } }
        }
    }

    private fun modify(f: (TransferUi) -> TransferUi) {
        _ui.update { s -> if (s is UiState.Transfer) UiState.Transfer(f(s.transfer)) else s }
    }

    private fun fail(e: Sp2pException) = modify {
        it.copy(status = Status.Failed, errorMessage = e.message, errorDetail = e.detail)
    }

    override fun cancel() {
        val s = _ui.value
        if (s is UiState.Transfer && s.transfer.status == Status.Preparing) {
            // No core transfer yet: stop opening files (the job releases them) and show Cancelled.
            job?.cancel()
            _ui.value = UiState.Transfer(s.transfer.copy(status = Status.Cancelled))
            return
        }
        transfer?.cancel()
    }

    override fun approve(allow: Boolean) {
        transfer?.approve(allow)
        if (allow) modify { it.copy(status = Status.Connecting, approval = null) }
    }

    override fun answerRelay(allow: Boolean) {
        transfer?.answerRelay(allow)
        if (allow) modify { it.copy(status = Status.Connecting) }
    }

    override fun dismiss() {
        job?.cancel()
        transfer = null
        link = null
        preview = null
        _ui.value = UiState.Home()
    }

    override fun onCleared() {
        transfer?.cancel()
    }

    private companion object {
        val SOFT_PREVIEW_CODES = setOf("sender_offline", "preview_unavailable", "network")

        fun hostOf(url: String) = url.substringAfter("://").trimEnd('/')
    }
}
