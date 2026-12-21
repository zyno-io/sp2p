// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.state

import android.app.Application
import android.net.Uri
import android.os.ParcelFileDescriptor
import io.zyno.sp2p.app.BuildConfig
import io.zyno.sp2p.app.keepalive.KeepAlive
import io.zyno.sp2p.app.keepalive.TransferBridge
import io.zyno.sp2p.app.storage.DownloadsStore
import io.zyno.sp2p.app.storage.PendingDownload
import io.zyno.sp2p.app.storage.SaveTarget
import io.zyno.sp2p.app.storage.TreeExporter
import io.zyno.sp2p.app.storage.chooseSaveTarget
import io.zyno.sp2p.core.Sp2pCore
import io.zyno.sp2p.core.Sp2pEvent
import io.zyno.sp2p.core.Sp2pException
import io.zyno.sp2p.core.Sp2pLink
import io.zyno.sp2p.core.Sp2pPreview
import io.zyno.sp2p.core.Sp2pSendEntry
import io.zyno.sp2p.core.Sp2pTransfer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

/**
 * Owns the one live transfer for the whole process: the core handle, its
 * event collection, the MediaStore session, the export copy and the
 * keep-alive decision. It outlives the activity and the ViewModel (which only
 * observe [state] and forward actions), so Back or swiping from Recents does
 * not stop a transfer that the job or foreground service is holding. Nothing
 * here is persisted: the link and its seed live in memory only.
 */
class TransferHost(
    private val app: Application,
    val core: Sp2pCore = Sp2pCore(BuildConfig.VERSION_NAME),
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
    private val keepAlive: (TransferUi?) -> Unit = { KeepAlive.sync(app, it) },
) {
    private val _state = MutableStateFlow<TransferUi?>(null)

    /** The current transfer, or null. Stays on a terminal state until [dismiss]. */
    val state: StateFlow<TransferUi?> = _state.asStateFlow()

    private val downloads = DownloadsStore(app.contentResolver)
    private val exporter = TreeExporter(app.contentResolver)

    @Volatile
    private var transfer: Sp2pTransfer? = null
    private var startJob: Job? = null
    private var collectJob: Job? = null
    private var exportJob: Job? = null

    @Volatile
    private var timedOut = false

    /** Deletes this app's leftover pending items; every receive waits for it. */
    private val purge: Job = scope.launch(Dispatchers.IO) {
        try {
            downloads.purgePending()
        } catch (_: Exception) {
            // Best effort: stale items are also reaped by the system.
        }
    }

    init {
        TransferBridge.canceller = ::cancel
        TransferBridge.onTimeout = ::onTimeout
        // Releases the job or service on every terminal state.
        scope.launch { _state.collect { keepAlive(it) } }
    }

    val busy: Boolean
        get() = _state.value?.let { !it.status.terminal } == true

    // ─── Receive ─────────────────────────────────────────────

    fun startReceive(link: Sp2pLink, preview: Sp2pPreview?) {
        if (busy) return
        begin(
            TransferUi(
                kind = Kind.Receive, status = Status.Connecting, name = preview?.name.orEmpty(),
                size = preview?.size ?: -1, isFolder = preview?.isFolder ?: false, fileCount = preview?.fileCount ?: 0,
            ),
        )
        startJob = scope.launch {
            var item: PendingDownload? = null
            var fdHandedOff = false
            try {
                purge.join()
                // A single file goes to MediaStore Downloads through a descriptor; a folder, or an
                // unknown sender (no preview), goes to app storage.
                if (preview != null && chooseSaveTarget(true, preview.isFolder) == SaveTarget.Downloads) {
                    // Assign inside withContext: a cancellation on its return must not lose the item.
                    withContext(Dispatchers.IO) {
                        downloads.create(preview.name.ifEmpty { "sp2p-download" }).also { item = it }
                    }
                    val created = item!!
                    // The core owns (and closes) the descriptor from this call on, even when it throws.
                    fdHandedOff = true
                    val t = core.startReceiveToFd(link, preview, created.fd, freeSpace())
                    attach(t, DownloadSession(downloads, created))
                } else {
                    // A fresh folder per receive: the core fails with "file exists" when the name is taken.
                    val dir = File(receivedDir(), System.currentTimeMillis().toString()).also { it.mkdirs() }
                    attach(core.startReceive(link, preview, dir))
                }
            } catch (e: Throwable) {
                item?.let { created ->
                    withContext(NonCancellable + Dispatchers.IO) {
                        if (!fdHandedOff) {
                            try {
                                ParcelFileDescriptor.adoptFd(created.fd).close()
                            } catch (_: IOException) {
                            }
                        }
                        downloads.discard(created.uri)
                    }
                }
                when (e) {
                    is CancellationException -> throw e
                    is Sp2pException -> fail(e)
                    is IOException -> fail(Sp2pException("storage", "Couldn't create the file in Downloads.", e.message.orEmpty()))
                    else -> throw e
                }
            }
        }
    }

    // ─── Send ────────────────────────────────────────────────

    fun startSend(uris: List<Uri>) {
        if (uris.isEmpty() || busy) return
        begin(TransferUi(kind = Kind.Send, status = Status.Preparing, fileCount = uris.size.toLong()))
        startJob = scope.launch {
            val resolver = app.contentResolver
            val entries = mutableListOf<Sp2pSendEntry>()
            try {
                // Open every descriptor now, while the grants are fresh.
                withContext(Dispatchers.IO) { uris.forEach { entries += Sp2pSendEntry.fromUri(resolver, it) } }
                val t = core.startSend(entries)
                _state.update { cur ->
                    cur?.copy(
                        name = if (entries.size == 1) entries[0].name else "${entries.size} files",
                        size = entries.sumOf { it.size },
                        isFolder = entries.size > 1,
                        fileCount = entries.size.toLong(),
                    )
                }
                attach(t)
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

    /** Resets for a new transfer and publishes its first state. */
    internal fun begin(initial: TransferUi): TransferUi {
        startJob?.cancel()
        collectJob?.cancel()
        exportJob?.cancel()
        transfer = null
        timedOut = false
        _state.value = initial
        return initial
    }

    /** Follows [t]'s events until its terminal one. */
    internal fun attach(t: Sp2pTransfer, session: DownloadSession? = null) {
        transfer = t
        collectJob?.cancel()
        collectJob = scope.launch {
            try {
                t.events.collect { raw ->
                    var e = raw
                    if (timedOut && e is Sp2pEvent.Failed && e.code == "cancelled") {
                        e = Sp2pEvent.Failed("timeout", "Android stopped the background transfer because it ran too long.", "")
                    }
                    // Publish or delete the pending Downloads item before the UI sees the result.
                    val ev = if (session != null) withContext(Dispatchers.IO) { session.onEvent(e) } else e
                    _state.update { it?.reduce(ev) }
                    if (session != null && ev is Sp2pEvent.Complete) _state.update { it?.let(session::markSaved) }
                }
            } finally {
                // Replaced or torn down before a terminal event: never leave a pending item behind.
                if (session != null) withContext(NonCancellable + Dispatchers.IO) { session.abandon() }
            }
        }
    }

    private fun fail(e: Sp2pException) = _state.update {
        it?.copy(status = Status.Failed, errorMessage = e.message, errorDetail = e.detail)
    }

    fun cancel() {
        val s = _state.value ?: return
        if (transfer == null && (s.status == Status.Preparing || s.status == Status.Connecting)) {
            // No core transfer yet: stop the start (it releases what it opened) and show Cancelled.
            startJob?.cancel()
            _state.value = s.copy(status = Status.Cancelled)
            return
        }
        transfer?.cancel()
    }

    /** Android's foreground-service time limit hit: stop the transfer with an explanation. */
    fun onTimeout() {
        timedOut = true
        cancel()
    }

    fun approve(allow: Boolean) {
        transfer?.approve(allow)
        if (allow) _state.update { it?.copy(status = Status.Connecting, approval = null) }
    }

    fun answerRelay(allow: Boolean) {
        transfer?.answerRelay(allow)
        if (allow) _state.update { it?.copy(status = Status.Connecting) }
    }

    /** Clears a finished transfer. A live one is left alone. */
    fun dismiss() {
        val s = _state.value ?: return
        if (!s.status.terminal) return
        collectJob?.cancel()
        exportJob?.cancel()
        transfer = null
        _state.value = null
    }

    // ─── Export (folder receive) ─────────────────────────────

    fun exportTo(tree: Uri) {
        val t = _state.value ?: return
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
        exportJob = scope.launch {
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

    fun cancelExport() {
        exportJob?.cancel()
    }

    /** Applies only while that transfer's done card is still showing. */
    private fun setExport(path: String, e: ExportUi) = _state.update { s ->
        if (s != null && s.status == Status.Done && s.savedPath == path) s.copy(export = e) else s
    }

    private fun receivedDir(): File = File(app.getExternalFilesDir(null) ?: app.filesDir, "Received")

    private fun freeSpace(): Long = receivedDir().parentFile?.usableSpace ?: 0

    companion object {
        @Volatile
        private var instance: TransferHost? = null

        fun get(app: Application): TransferHost =
            instance ?: synchronized(this) { instance ?: TransferHost(app).also { instance = it } }
    }
}
