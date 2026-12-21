// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import io.zyno.sp2p.app.ui.FakeData
import io.zyno.sp2p.app.ui.FakeState
import io.zyno.sp2p.app.ui.NoActions
import io.zyno.sp2p.app.ui.Sp2pScreen
import io.zyno.sp2p.app.ui.Sp2pTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.ParameterizedRobolectricTestRunner.Parameters
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders every [FakeState] in light and dark on a phone and a tablet. The
 * PNGs land in build/screenshots/<device>/<theme>/<state>.png (relative to
 * apps/android/app), which CI uploads. Run with
 * `./gradlew :app:recordRoborazziDebug`; a plain `testDebugUnitTest` skips the
 * image comparison and only checks that every state renders.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35])
class ScreenshotTest(
    private val state: FakeState,
    private val dark: Boolean,
    private val device: Device,
) {
    enum class Device(val qualifiers: String) {
        Phone("w411dp-h891dp-xxhdpi"),
        Tablet("w800dp-h1280dp-xhdpi"),
    }

    @get:Rule
    val rule = createComposeRule()

    @Test
    fun capture() {
        RuntimeEnvironment.setQualifiers("+${device.qualifiers}")
        rule.setContent {
            Sp2pTheme(darkTheme = dark) {
                Sp2pScreen(state.state, FakeData.info, FakeData.clock, NoActions)
            }
        }
        val theme = if (dark) "dark" else "light"
        rule.onRoot().captureRoboImage("build/screenshots/${device.name.lowercase()}/$theme/${state.id}.png")
    }

    companion object {
        @JvmStatic
        @Parameters(name = "{2}-{1}-{0}")
        fun params(): List<Array<Any>> = buildList {
            for (device in Device.entries) for (dark in listOf(false, true)) for (s in FakeState.entries) {
                add(arrayOf(s, dark, device))
            }
        }
    }
}
