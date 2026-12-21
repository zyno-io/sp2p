// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import io.zyno.sp2p.core.appcore.Appcore
import io.zyno.sp2p.core.appcore.Link
import io.zyno.sp2p.core.appcore.Preview

/**
 * A parsed transfer link (https, `sp2p://` or a bare `id-seed` code). It keeps
 * the secret inside the core handle: it is never part of [toString].
 */
class Sp2pLink internal constructor(internal val handle: Link, private val defaultServer: String) {
    val host: String get() = handle.host()
    val sessionId: String get() = handle.sessionID()

    /** False for a link on a server other than the default one. */
    val isDefaultServer: Boolean get() = handle.isDefaultServer(defaultServer)

    /** False for a legacy link without the post-quantum suite. */
    val postQuantum: Boolean get() = handle.postQuantum()

    override fun toString() = "Sp2pLink(host=$host)"

    companion object {
        /** Parses user input. Throws [Sp2pException] with code `invalid_link`. */
        fun parse(input: String, defaultServer: String = Appcore.DefaultServerURL): Sp2pLink =
            coreCall { Sp2pLink(Appcore.parseLink(input.trim(), defaultServer), defaultServer) }
    }
}

/** The sender's summary of what is shared. */
class Sp2pPreview internal constructor(
    val name: String,
    val size: Long,
    val isFolder: Boolean,
    val fileCount: Long,
    internal val handle: Preview,
) {
    override fun toString() = "Sp2pPreview(name=$name, size=$size, isFolder=$isFolder, fileCount=$fileCount)"
}

/** Runs a core call and converts its Go error into a [Sp2pException]. */
internal inline fun <T> coreCall(block: () -> T): T =
    try {
        block()
    } catch (e: Sp2pException) {
        throw e
    } catch (e: Exception) {
        throw e.toSp2pException()
    }

internal fun Exception.toSp2pException(): Sp2pException {
    val code = Appcore.errorCode(this).ifEmpty { "internal" }
    return Sp2pException(code, message ?: Appcore.message(code), Appcore.errorDetail(this))
}
