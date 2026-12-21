// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.zyno.sp2p.app.BuildConfig
import io.zyno.sp2p.app.keepalive.KeepAlive
import io.zyno.sp2p.app.keepalive.TransferBridge
import io.zyno.sp2p.app.storage.DownloadsStore
import io.zyno.sp2p.app.storage.PendingAction
import io.zyno.sp2p.app.storage.PendingDownload
import io.zyno.sp2p.app.storage.PendingPolicy
import io.zyno.sp2p.app.storage.SaveTarget
import io.zyno.sp2p.app.storage.TreeExporter
import io.zyno.sp2p.app.storage.chooseSaveTarget
import io.zyno.sp2p.app.ui.Actions
import io.zyno.sp2p.core.Sp2pCore
import io.zyno.sp2p.core.Sp2pEvent
import io.zyno.sp2p.core.Sp2pException
import io.zyno.sp2p.core.Sp2pLink
import io.zyno.sp2p.core.Sp2pPreview
import io.zyno.sp2p.core.Sp2pSendEntry
import io.zyno.sp2p.core.Sp2pTransfer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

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
    private var exportJob: Job? = null
    private val downloads = DownloadsStore(app.contentResolver)
    private val exporter = TreeExporter(app.contentResolver)

    init {
        // The job or service that keeps the process alive follows the state published here.
        TransferBridge.canceller = ::cancel
        viewModelScope.launch {
            _ui.collect { KeepAlive.sync(app, (it as? UiState.Transfer)?.transfer) }
        }
    }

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
        exportJob?.cancel()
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
                _ui.value = UiState.Link(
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
        _ui.value = UiState.Home()
    }

    override fun acceptLink() {
        val l = link ?: return
        val p = preview
        transfer = null
        exportJob?.cancel()
        val start = TransferUi(
            kind = Kind.Receive, status = Status.Connecting, name = p?.name.orEmpty(),
            size = p?.size ?: -1, isFolder = p?.isFolder ?: false, fileCount = p?.fileCount ?: 0,
        )
        _ui.value = UiState.Transfer(start)
        job?.cancel()
        job = viewModelScope.launch {
            try {
                // A single file goes to MediaStore Downloads through a descriptor; a folder, or an
                // unknown sender (no preview), goes to app storage.
                if (p != null && chooseSaveTarget(true, p.isFolder) == SaveTarget.Downloads) {
                    val item = withContext(Dispatchers.IO) { downloads.create(p.name.ifEmpty { "sp2p-download" }) }
                    val t = try {
                        core.startReceiveToFd(l, p, item.fd, freeSpace())
                    } catch (e: Sp2pException) {
                        downloads.discard(item.uri)
                        throw e
                    }
                    follow(t, DownloadSession(downloads, item))
                } else {
                    // A fresh folder per receive: the core fails with "file exists" when the name is already taken.
                    val dir = File(receivedDir(), System.currentTimeMillis().toString()).also { it.mkdirs() }
                    follow(core.startReceive(l, p, dir))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Sp2pException) {
                fail(e)
            } catch (e: IOException) {
                fail(Sp2pException("storage", "Couldn't create the file in Downloads.", e.message.orEmpty()))
            }
        }
    }

    private fun receivedDir(): File {
        val app = getApplication<Application>()
        return File(app.getExternalFilesDir(null) ?: app.filesDir, "Received")
    }

    private fun freeSpace(): Long = receivedDir().parentFile?.usableSpace ?: 0

    // ─── Export (folder receive) ─────────────────────────────

    /** The activity launches the tree picker; it calls [exportTo] with the result. */
    override fun exportFolder() = Unit

    fun exportTo(tree: Uri?) {
        if (tree == null) return
        val t = (_ui.value as? UiState.Transfer)?.transfer ?: return
        if (t.kind != Kind.Receive || t.status != Status.Done || t.savedPath.isEmpty() || t.export is ExportUi.Copying) return
        val path = t.savedPath
        val received = receivedDir().canonicalFile
        val src = File(path).canonicalFile
        if (!src.path.startsWith(received.path + File.separator) || !src.isDirectory) {
            setExport(path, ExportUi.Failed("The received folder is no longer there."))
            return
        }
        exportJob?.cancel()
        setExport(path, ExportUi.Copying(0, 0))
        exportJob = viewModelScope.launch {
            try {
                val name = withContext(Dispatchers.IO) {
                    exporter.export(tree, src) { done, total -> setExport(path, ExportUi.Copying(done, total)) }
                }
                setExport(path, ExportUi.Done("$name, in the folder you picked"))
            } catch (e: CancellationException) {
                setExport(path, ExportUi.None)
                throw e
            } catch (e: Exception) {
                setExport(path, ExportUi.Failed(e.message ?: "The copy failed."))
            }
        }
    }

    override fun cancelExport() {
        exportJob?.cancel()
    }

    /** Applies only while that transfer's done card is still showing. */
    private fun setExport(path: String, e: ExportUi) = _ui.update { s ->
        if (s is UiState.Transfer && s.transfer.status == Status.Done && s.transfer.savedPath == path) {
            UiState.Transfer(s.transfer.copy(export = e))
        } else s
    }

    // ─── Send ────────────────────────────────────────────────

    fun startSend(uris: List<Uri>) {
        if (uris.isEmpty() || isBusy()) return
        job?.cancel()
        exportJob?.cancel()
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

    private fun follow(t: Sp2pTransfer, session: DownloadSession? = null) {
        transfer = t
        job?.cancel()
        job = viewModelScope.launch {
            try {
                t.events.collect { e ->
                    // Publish or delete the pending Downloads item before the UI sees the result.
                    val ev = if (session != null) withContext(Dispatchers.IO) { session.onEvent(e) } else e
                    modify { it.reduce(ev) }
                    if (session != null && ev is Sp2pEvent.Complete) modify { session.markSaved(it) }
                }
            } finally {
                // Cleared or replaced before a terminal event: never leave a pending item behind.
                if (session != null) withContext(NonCancellable + Dispatchers.IO) { session.abandon() }
            }
        }
    }

    /** One single-file receive into MediaStore: owns the pending item's fate. */
    private class DownloadSession(private val store: DownloadsStore, private val item: PendingDownload) {
        private val policy = PendingPolicy()

        fun onEvent(e: Sp2pEvent): Sp2pEvent {
            val status = when (e) {
                is Sp2pEvent.Complete -> Status.Done
                is Sp2pEvent.Failed -> if (e.code == "cancelled") Status.Cancelled else Status.Failed
                else -> return e
            }
            when (policy.settle(status)) {
                PendingAction.Publish -> try {
                    store.publish(item.uri)
                } catch (x: Exception) {
                    store.discard(item.uri)
                    return Sp2pEvent.Failed("storage", "Couldn't save the file to Downloads.", x.message.orEmpty())
                }
                PendingAction.Discard -> store.discard(item.uri)
                PendingAction.None -> Unit
            }
            return e
        }

        fun abandon() {
            if (policy.abandon() == PendingAction.Discard) store.discard(item.uri)
        }

        fun markSaved(t: TransferUi): TransferUi =
            if (t.status != Status.Done) t
            else t.copy(savedUri = item.uri.toString(), savedWhere = "Downloads › ${item.displayName}", savedMime = item.mime)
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
        exportJob?.cancel()
        transfer = null
        link = null
        preview = null
        _ui.value = UiState.Home()
    }

    override fun onCleared() {
        TransferBridge.canceller = null
        transfer?.cancel()
        KeepAlive.sync(getApplication(), null)
    }

    private companion object {
        val SOFT_PREVIEW_CODES = setOf("sender_offline", "preview_unavailable", "network")

        fun hostOf(url: String) = url.substringAfter("://").trimEnd('/')
    }
}
