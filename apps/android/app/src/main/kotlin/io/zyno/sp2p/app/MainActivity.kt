// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.core.content.IntentCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.zyno.sp2p.app.state.AppViewModel
import io.zyno.sp2p.app.state.keepScreenOn
import io.zyno.sp2p.app.ui.Actions
import io.zyno.sp2p.app.ui.Clock
import io.zyno.sp2p.app.ui.FakeData
import io.zyno.sp2p.app.ui.FakeState
import io.zyno.sp2p.app.ui.NoActions
import io.zyno.sp2p.app.ui.Sp2pScreen
import io.zyno.sp2p.app.ui.Sp2pTheme

class MainActivity : ComponentActivity() {
    private val vm: AppViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Debug builds can show a fixed screenshot state: --es fake 04-receive-preview
        val fake = if (BuildConfig.DEBUG) FakeState.entries.firstOrNull { it.id == intent.getStringExtra("fake") } else null
        setContent {
            Sp2pTheme {
                if (fake != null) {
                    Sp2pScreen(fake.state, FakeData.info, FakeData.clock, NoActions, Modifier.safeDrawingPadding())
                } else {
                    val photos = rememberLauncherForActivityResult(ActivityResultContracts.PickMultipleVisualMedia()) {
                        vm.startSend(it)
                    }
                    val files = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) {
                        vm.startSend(it)
                    }
                    val actions = remember {
                        object : Actions by vm {
                            override fun pickPhotos() = photos.launch(
                                PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo),
                            )

                            override fun pickFiles() = files.launch(arrayOf("*/*"))
                        }
                    }
                    val state by vm.ui.collectAsStateWithLifecycle()
                    val keepOn = state.keepScreenOn
                    // Hold the screen only while connecting or moving data.
                    DisposableEffect(keepOn) {
                        if (keepOn) window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                        onDispose { window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON) }
                    }
                    Sp2pScreen(state, vm.info, Clock.system(), actions, Modifier.safeDrawingPadding())
                }
            }
        }
        if (fake == null && savedInstanceState == null) handle(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handle(intent)
    }

    /** `sp2p://` deep links go to Receive; shared files and text go to Send (or Receive, if the text is a link). */
    private fun handle(intent: Intent) {
        // Relaunching from Recents must not replay the original deep link or share.
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        when (intent.action) {
            Intent.ACTION_VIEW -> intent.data?.let { vm.openLink(it.toString()) }
            Intent.ACTION_SEND -> {
                val uri = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                if (uri != null) {
                    if (uri.scheme == "content") vm.startSend(listOf(uri))
                }
                else intent.getStringExtra(Intent.EXTRA_TEXT)?.let { vm.openLink(it) }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val uris = IntentCompat.getParcelableArrayListExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                val safe = uris?.filter { it.scheme == "content" }.orEmpty()
                if (safe.isNotEmpty()) vm.startSend(safe)
            }
        }
    }
}
