// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.keepalive

import android.app.job.JobInfo
import android.app.job.JobScheduler
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.ContextCompat
import io.zyno.sp2p.app.state.TransferUi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.takeWhile

/**
 * Process-wide link between the TransferHost (which owns the transfer) and the
 * job or foreground service that keeps the process alive for it.
 */
object TransferBridge {
    val transfer = MutableStateFlow<TransferUi?>(null)

    /** Cancels the live transfer; set by the TransferHost, called on the main thread. */
    @Volatile
    var canceller: (() -> Unit)? = null

    /** Android's foreground-service time limit was hit (API 35+); set by the host, called on the main thread. */
    @Volatile
    var onTimeout: (() -> Unit)? = null

    val hold: Boolean get() = transfer.value?.holdKeepAlive == true
}

/**
 * Starts the right keep-alive for the OS version when a transfer starts
 * connecting or moving data. The job or service stops itself on its own when
 * [TransferBridge] reports a state that no longer holds, so every terminal
 * state ends it.
 *
 * API 34+: a user-initiated data transfer job. API 29-33: a `dataSync`
 * foreground service.
 */
object KeepAlive {
    private var running = false

    @Synchronized
    fun sync(context: Context, t: TransferUi?) {
        TransferBridge.transfer.value = t
        if (t?.holdKeepAlive == true && !running) {
            running = start(context.applicationContext)
        }
    }

    /** Called by the job or service as it ends: restart if the transfer holds again meanwhile. */
    @Synchronized
    fun stopped(context: Context, restartIfHeld: Boolean = true) {
        running = false
        if (restartIfHeld && TransferBridge.hold) running = start(context.applicationContext)
    }

    private fun start(app: Context): Boolean {
        // Starting from the background can be refused (no visible UI); the transfer then just runs unprotected.
        if (Build.VERSION.SDK_INT >= 34 && scheduleJob(app)) return true
        return try {
            ContextCompat.startForegroundService(app, Intent(app, TransferService::class.java))
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun scheduleJob(app: Context): Boolean = try {
        val scheduler = app.getSystemService(JobScheduler::class.java)
        val job = JobInfo.Builder(JOB_ID, ComponentName(app, TransferJobService::class.java))
            .setUserInitiated(true)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .build()
        scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS
    } catch (_: Exception) {
        false
    }

    const val JOB_ID = 0x5002
}

/** Collects the bridge while the transfer holds, posting at most one notification a second. */
internal suspend fun runWhileHeld(update: (NotificationModel) -> Unit) {
    val throttle = NotificationThrottle()
    TransferBridge.transfer.takeWhile { it?.holdKeepAlive == true }.collect { t ->
        if (t == null) return@collect
        val model = NotificationModel.of(t)
        if (throttle.shouldPost(System.currentTimeMillis(), t.status)) update(model)
    }
}
