// SPDX-License-Identifier: MIT OR Apache-2.0
package dev.sorane.send.app

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val SoraneBrandBlue = Color(0xFF1E50B5)
val SoraneBrandBlueLight = Color(0xFF4C7BE0)
val SoraneVerifiedGreen = Color(0xFF15803D)
val SoraneVerifiedGreenDark = Color(0xFF4ADE80)
val SoraneWarningAmber = Color(0xFFB45309)
val SoraneWarningAmberDark = Color(0xFFFBBF24)
val SoraneSensitiveRose = Color(0xFFBE123C)
val SoraneSensitiveRoseDark = Color(0xFFFB7185)

private val LightColors = lightColorScheme(
    primary = SoraneBrandBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBE6FF),
    onPrimaryContainer = Color(0xFF0A245E),
    secondary = Color(0xFF475569),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE2E8F0),
    onSecondaryContainer = Color(0xFF0F172A),
    background = Color(0xFFF6F8FC),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFEDF1F7),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    outlineVariant = Color(0xFFE2E8F0),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF8AB4FF),
    onPrimary = Color(0xFF072357),
    primaryContainer = Color(0xFF163A82),
    onPrimaryContainer = Color(0xFFDCE7FF),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    secondaryContainer = Color(0xFF1E293B),
    onSecondaryContainer = Color(0xFFE2E8F0),
    background = Color(0xFF0F1117),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF171A23),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF222634),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF334155),
    outlineVariant = Color(0xFF252B3B),
)

@Composable
fun SoraneTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
