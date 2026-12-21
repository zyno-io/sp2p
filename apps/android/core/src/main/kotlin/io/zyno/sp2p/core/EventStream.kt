// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.receiveAsFlow

/**
 * Buffers a transfer's events from the moment it starts, so nothing is lost
 * before the UI collects. The stream closes after the final event
 * ([Sp2pEvent.Complete] or [Sp2pEvent.Failed]). It has one collector.
 */
internal class EventStream(private val onFinished: () -> Unit = {}) {
    private val channel = Channel<Sp2pEvent>(Channel.UNLIMITED)

    val flow: Flow<Sp2pEvent> = channel.receiveAsFlow()

    /** Called from the core's callback goroutine. Never blocks. */
    fun emit(event: Sp2pEvent) {
        channel.trySend(event)
        if (event is Sp2pEvent.Complete || event is Sp2pEvent.Failed) {
            channel.close()
            onFinished()
        }
    }
}
