// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.dp

// Palette from web/style.css so the apps read as the same product. Static on
// purpose (no dynamic color): screenshots must be deterministic.
private val Light = lightColorScheme(
    primary = Color(0xFF4F46E5),
    onPrimary = Color.White,
    background = Color(0xFFF6F7F9),
    onBackground = Color(0xFF15171C),
    surface = Color.White,
    onSurface = Color(0xFF15171C),
    surfaceVariant = Color(0xFFECEEF2),
    onSurfaceVariant = Color(0xFF4A4F5C),
    outline = Color(0xFFCFD3DB),
    outlineVariant = Color(0xFFE3E5EA),
    error = Color(0xFFC4320A),
    onError = Color.White,
    // secondary = "ok" green, tertiary = "warn" amber; see okColor()/warnColor().
    secondary = Color(0xFF067647),
    tertiary = Color(0xFFA15C07),
)

private val Dark = darkColorScheme(
    primary = Color(0xFF5B52F0),
    onPrimary = Color.White,
    background = Color(0xFF0C0D10),
    onBackground = Color(0xFFECECF0),
    surface = Color(0xFF131418),
    onSurface = Color(0xFFECECF0),
    surfaceVariant = Color(0xFF1B1D23),
    onSurfaceVariant = Color(0xFFAEB2BD),
    outline = Color(0xFF333741),
    outlineVariant = Color(0xFF24272E),
    error = Color(0xFFFF8A73),
    onError = Color(0xFF15171C),
    secondary = Color(0xFF5AD49A),
    tertiary = Color(0xFFF8C55C),
)

private val AppShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
)

@Composable
fun Sp2pTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (darkTheme) Dark else Light, shapes = AppShapes, content = content)
}

val okColor: Color @Composable get() = MaterialTheme.colorScheme.secondary
val warnColor: Color @Composable get() = MaterialTheme.colorScheme.tertiary
