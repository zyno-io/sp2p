// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppLinkTest {
    private val code = "k7m2p9xq-3kTMd92mB1x0Qw7RZeYh5A"

    private fun view(uri: String) =
        Intent(Intent.ACTION_VIEW, Uri.parse(uri)).addCategory(Intent.CATEGORY_BROWSABLE)

    private fun resolves(uri: String): Boolean {
        val pm = ApplicationProvider.getApplicationContext<android.app.Application>().packageManager
        return pm.queryIntentActivities(view(uri), PackageManager.MATCH_ALL)
            .any { it.activityInfo.name == MainActivity::class.java.name }
    }

    @Test
    fun httpsReceiveLinkResolvesToMainActivity() {
        assertTrue(resolves("https://sp2p.io/r#$code"))
    }

    @Test
    fun customSchemeStillResolves() {
        assertTrue(resolves("sp2p://example.com/r#$code"))
    }

    @Test
    fun otherPathsAndHostsDoNotResolve() {
        assertTrue(!resolves("https://sp2p.io/robots.txt"))
        assertTrue(!resolves("https://sp2p.io/r/x"))
        assertTrue(!resolves("https://example.com/r#$code"))
        assertTrue(!resolves("http://sp2p.io/r#$code"))
    }

    @Test
    fun viewLinkKeepsTheFragment() {
        assertEquals("https://sp2p.io/r#$code", viewLink(view("https://sp2p.io/r#$code")))
        assertEquals("sp2p://h.example/r#$code", viewLink(view("sp2p://h.example/r#$code")))
    }

    @Test
    fun viewLinkIgnoresNonViewIntents() {
        assertNull(viewLink(Intent(Intent.ACTION_SEND, Uri.parse("https://sp2p.io/r#$code"))))
    }
}
