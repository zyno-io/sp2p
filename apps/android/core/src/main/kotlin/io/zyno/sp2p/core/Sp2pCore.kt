// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import io.zyno.sp2p.core.appcore.Appcore
import io.zyno.sp2p.core.appcore.Opener
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import java.io.File

/**
 * Kotlin entry point to the Go core (gomobile AAR).
 *
 * @param clientVersion the app's versionName; sent as Options.ClientVersion.
 * @param serverUrl empty for the default server (https://sp2p.io).
 */
class Sp2pCore(private val clientVersion: String, private val serverUrl: String = "") {
    val defaultServer: String get() = serverUrl.ifEmpty { Appcore.DefaultServerURL }

    private fun options() = Appcore.newOptions().also {
        it.serverURL = serverUrl
        it.clientApp = CLIENT_APP
        it.clientVersion = clientVersion
    }

    fun parseLink(input: String): Sp2pLink = Sp2pLink.parse(input, defaultServer)

    /**
     * Fetches the sender's preview (20 s core timeout). Cancelling the calling
     * coroutine cancels the fetch in the core. Throws [Sp2pException].
     */
    suspend fun fetchPreview(link: Sp2pLink): Sp2pPreview = coroutineScope {
        val fetch = Appcore.newPreviewFetch(options(), link.handle)
        // The child returns a Result so a core "cancelled" error caused by our own
        // cancellation can never replace the CancellationException.
        val run = async(Dispatchers.IO) {
            runCatching {
                coreCall {
                    val p = fetch.run()
                    Sp2pPreview(p.name, p.size, p.isFolder, p.fileCount, p)
                }
            }
        }
        val result = try {
            run.await()
        } catch (e: CancellationException) {
            fetch.cancel() // makes the blocked Run return so the scope can finish
            throw e
        }
        ensureActive()
        result.getOrThrow()
    }

    /**
     * Starts a receive into [outputDir]. [approvedPreview] is the preview the
     * user saw and accepted (from [fetchPreview] for the same link); without
     * one the core asks through [Sp2pEvent.ApprovalNeeded].
     */
    fun startReceive(link: Sp2pLink, approvedPreview: Sp2pPreview?, outputDir: File): Sp2pTransfer {
        val req = Appcore.newReceiveRequest()
        req.outputDir = outputDir.absolutePath
        // Bounds a streaming sender (whose size is unknown) by the free space.
        req.maxBytes = outputDir.usableSpace.coerceAtLeast(1)
        approvedPreview?.let { req.setApprovedPreview(it.handle) }
        val stream = EventStream()
        val t = coreCall { Appcore.startReceive(options(), link.handle, req, ListenerAdapter(stream::emit)) }
        return CoreTransfer(t, stream)
    }

    /**
     * Starts a single-file receive into [fd] (a detached descriptor; the core
     * owns and closes it, even when this throws). A folder sender fails with
     * `invalid_request`, so only use this when the preview said it is a file.
     * [maxBytes] bounds a streaming sender whose size is unknown.
     */
    fun startReceiveToFd(link: Sp2pLink, approvedPreview: Sp2pPreview?, fd: Int, maxBytes: Long): Sp2pTransfer {
        val req = Appcore.newReceiveRequest()
        req.setOutputFD(fd.toLong())
        req.maxBytes = maxBytes.coerceAtLeast(1)
        approvedPreview?.let { req.setApprovedPreview(it.handle) }
        val stream = EventStream()
        val t = coreCall { Appcore.startReceive(options(), link.handle, req, ListenerAdapter(stream::emit)) }
        return CoreTransfer(t, stream)
    }

    /**
     * Starts a send. The entries' descriptors are handed to the core lazily;
     * any the core never read are closed when the transfer ends.
     */
    fun startSend(entries: List<Sp2pSendEntry>): Sp2pTransfer {
        val req = Appcore.newSendRequest()
        val names = Sp2pSendEntry.uniqueNames(entries.map { it.name })
        entries.forEachIndexed { i, e ->
            req.addEntry(names[i], e.size, e.modifiedUnix, Opener { e.open() })
        }
        val stream = EventStream { entries.forEach { it.release() } }
        val t = try {
            coreCall { Appcore.startSend(options(), req, ListenerAdapter(stream::emit)) }
        } catch (e: Sp2pException) {
            entries.forEach { it.release() }
            throw e
        }
        return CoreTransfer(t, stream)
    }

    companion object {
        const val CLIENT_APP = "android"
    }
}
