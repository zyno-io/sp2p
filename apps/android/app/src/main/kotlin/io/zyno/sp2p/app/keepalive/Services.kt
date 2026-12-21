// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.keepalive

import android.app.Service
import android.app.job.JobParameters
import android.app.job.JobService
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

private fun initialModel() = TransferBridge.transfer.value?.let(NotificationModel::of)
    ?: NotificationModel("SP2P transfer", "Connecting…", 0, 0)

/** Android 10-13: a `dataSync` foreground service held only while a transfer connects or moves data. */
class TransferService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Must go foreground at once, even if the transfer already ended.
        startForeground(
            Notifications.ID, Notifications.build(this, initialModel()),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
        )
        scope.launch {
            runWhileHeld { m ->
                getSystemService(android.app.NotificationManager::class.java)
                    .notify(Notifications.ID, Notifications.build(this@TransferService, m))
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        return START_NOT_STICKY
    }

    /** The dataSync time limit (API 35+): the OS stops us shortly, so end the transfer with an error and stop. */
    override fun onTimeout(startId: Int, fgsType: Int) {
        TransferBridge.onTimeout?.invoke()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        scope.cancel()
        KeepAlive.stopped(this)
    }
}

/** Android 14+: a user-initiated data transfer job, held only while a transfer connects or moves data. */
class TransferJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    override fun onStartJob(params: JobParameters): Boolean {
        if (!TransferBridge.hold) {
            KeepAlive.stopped(this)
            return false
        }
        setNotification(
            params, Notifications.ID, Notifications.build(this, initialModel()),
            JOB_END_NOTIFICATION_POLICY_REMOVE,
        )
        scope.launch {
            runWhileHeld { m ->
                setNotification(params, Notifications.ID, Notifications.build(this@TransferJobService, m), JOB_END_NOTIFICATION_POLICY_REMOVE)
            }
            jobFinished(params, false)
            KeepAlive.stopped(this@TransferJobService)
        }
        return true
    }

    /** The user stopped it (Task Manager) or the system did: stop the transfer too. */
    override fun onStopJob(params: JobParameters): Boolean {
        scope.cancel()
        TransferBridge.canceller?.invoke()
        KeepAlive.stopped(this, restartIfHeld = false)
        return false
    }
}
