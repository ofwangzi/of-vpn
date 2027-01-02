package io.ofvpn.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/**
 * Exact design tokens mirrored from desktop `ui/src/theme.ts` (Apple HIG Liquid Glass palette).
 */
@Immutable
data class OfVpnColors(
    val isDark: Boolean,
    val bg: Color,
    val sidebar: Color,
    val surface: Color,
    val elevated: Color,
    val text: Color,
    val muted: Color,
    val faint: Color,
    val accent: Color,
    val accentInk: Color,
    val ok: Color,
    val bad: Color,
    val warn: Color,
    val info: Color,
    val track: Color,
    val trackOn: Color,
    val line: Color,
    val glassBg: Color,
    val glassStroke: Color,
)

val LightOfVpnColors = OfVpnColors(
    isDark = false,
    bg = Color(0xFFF5F5F7),
    sidebar = Color(0xFFECEEF2),
    surface = Color(0xFFFFFFFF),
    elevated = Color(0xFFFFFFFF),
    text = Color(0xFF1D1D1F),
    muted = Color(0xFF5C5C62),
    faint = Color(0xFF6E6E74),
    accent = Color(0xFF2E6FA9),
    accentInk = Color(0xFFFFFFFF),
    ok = Color(0xFF2B7550),
    bad = Color(0xFFAE3C38),
    warn = Color(0xFF9E601D),
    info = Color(0xFF26649E),
    track = Color(0xFFD6D8DF),
    trackOn = Color(0xFF2E6FA9),
    line = Color(0x141D1D1F),
    glassBg = Color(0xC2FFFFFF),
    glassStroke = Color(0xD9FFFFFF),
)

val DarkOfVpnColors = OfVpnColors(
    isDark = true,
    bg = Color(0xFF161618),
    sidebar = Color(0xFF1C1C1E),
    surface = Color(0xFF202023),
    elevated = Color(0xFF2C2C30),
    text = Color(0xFFF2F2F5),
    muted = Color(0xFFB6B6BE),
    faint = Color(0xFFA2A2AB),
    accent = Color(0xFF73B8F8),
    accentInk = Color(0xFF050D17),
    ok = Color(0xFF68D39A),
    bad = Color(0xFFF08A84),
    warn = Color(0xFFE2A556),
    info = Color(0xFF73B8F8),
    track = Color(0xFF34343A),
    trackOn = Color(0xFF73B8F8),
    line = Color(0x12FFFFFF),
    glassBg = Color(0xC4222328),
    glassStroke = Color(0x24FFFFFF),
)

val LocalOfVpnColors = staticCompositionLocalOf { LightOfVpnColors }

@Composable
fun OfVpnTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val tokens = if (darkTheme) DarkOfVpnColors else LightOfVpnColors
    val m3Scheme = if (darkTheme) {
        darkColorScheme(
            primary = tokens.accent,
            onPrimary = tokens.accentInk,
            background = tokens.bg,
            onBackground = tokens.text,
            surface = tokens.surface,
            onSurface = tokens.text,
            error = tokens.bad,
        )
    } else {
        lightColorScheme(
            primary = tokens.accent,
            onPrimary = tokens.accentInk,
            background = tokens.bg,
            onBackground = tokens.text,
            surface = tokens.surface,
            onSurface = tokens.text,
            error = tokens.bad,
        )
    }

    CompositionLocalProvider(LocalOfVpnColors provides tokens) {
        MaterialTheme(colorScheme = m3Scheme, content = content)
    }
}
