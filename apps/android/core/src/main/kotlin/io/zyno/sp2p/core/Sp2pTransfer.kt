// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import io.zyno.sp2p.core.appcore.Transfer
import kotlinx.coroutines.flow.Flow

/** A running send or receive. */
interface Sp2pTransfer {
    /** Events in delivery order; ends after [Sp2pEvent.Complete] or [Sp2pEvent.Failed]. Collect once. */
    val events: Flow<Sp2pEvent>

    fun cancel()

    /** Answers a [Sp2pEvent.RelayPrompt]. No-op when none is pending. */
    fun answerRelay(allow: Boolean)

    /** Answers a [Sp2pEvent.ApprovalNeeded]. No-op when none is pending. */
    fun approve(allow: Boolean)
}

internal class CoreTransfer(
    private val transfer: Transfer,
    private val stream: EventStream,
) : Sp2pTransfer {
    override val events: Flow<Sp2pEvent> get() = stream.flow

    override fun cancel() = transfer.cancel()

    override fun answerRelay(allow: Boolean) = transfer.answerRelay(allow)

    override fun approve(allow: Boolean) = transfer.approve(allow)
}
