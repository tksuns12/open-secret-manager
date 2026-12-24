// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.content.Context
import android.graphics.Color as AndroidColor
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.opensecretmanager.vault.ItemKind

// Unified Open Secret Manager design system across Desktop, Browser Extension,
// Android, and iOS: Porcelain (#EEEDE9 / #FFFFFF) in light mode and Pure
// Neutral Graphite (#0E0E10 / #19191C) in dark mode, with Terracotta brand
// accents tuned for WCAG 2.1 AA (>= 4.5:1) contrast and curated mineral
// pigment item avatars. System fonts only: nothing is downloaded or bundled.

/** User-chosen theme mode stored locally on this phone. */
enum class AppThemeMode(val code: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark"),
    ;

    companion object {
        fun fromCode(code: String?): AppThemeMode = entries.firstOrNull { it.code == code } ?: SYSTEM
    }
}

/** Reactive theme preference shared by every Activity in the app. */
object AppTheme {
    private const val PREFERENCES = "settings"
    private const val KEY = "app-theme"

    var preference by mutableStateOf(AppThemeMode.SYSTEM)
        private set

    fun load(context: Context) {
        val stored = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).getString(KEY, null)
        preference = AppThemeMode.fromCode(stored)
    }

    fun set(context: Context, mode: AppThemeMode) {
        preference = mode
        context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE).edit().apply {
            if (mode == AppThemeMode.SYSTEM) remove(KEY) else putString(KEY, mode.code)
        }.apply()
    }

    fun isDark(systemDark: Boolean): Boolean = when (preference) {
        AppThemeMode.SYSTEM -> systemDark
        AppThemeMode.LIGHT -> false
        AppThemeMode.DARK -> true
    }
}

private val TerracottaLight = Color(0xFFA84426) // >= 5.1:1 on #EEEDE9, >= 5.9:1 with #FFFFFF
private val TerracottaDark = Color(0xFFED9676) // >= 7.7:1 on #19191C, >= 8.2:1 with #1A0F0A

private val Dark = darkColorScheme(
    primary = TerracottaDark,
    onPrimary = Color(0xFF1A0F0A),
    primaryContainer = Color(0xFF33221C),
    onPrimaryContainer = Color(0xFFF5B197),
    secondary = Color(0xFFD2D2D6),
    onSecondary = Color(0xFF141416),
    secondaryContainer = Color(0xFF242428),
    onSecondaryContainer = Color(0xFFF4F4F5),
    tertiary = Color(0xFFF4CA7C),
    onTertiary = Color(0xFF1A140A),
    tertiaryContainer = Color(0xFF251E13),
    onTertiaryContainer = Color(0xFFF4CA7C),
    background = Color(0xFF0E0E10),
    onBackground = Color(0xFFF4F4F5),
    surface = Color(0xFF0E0E10),
    onSurface = Color(0xFFF4F4F5),
    surfaceVariant = Color(0xFF1D1D20),
    onSurfaceVariant = Color(0xFF9C9CA3),
    surfaceContainerLowest = Color(0xFF0B0B0D),
    surfaceContainerLow = Color(0xFF151517),
    surfaceContainer = Color(0xFF19191C),
    surfaceContainerHigh = Color(0xFF222226),
    surfaceContainerHighest = Color(0xFF2A2A2F),
    outline = Color(0xFF52525A),
    outlineVariant = Color(0xFF2A2A2E),
    inverseSurface = Color(0xFFF4F4F5),
    inverseOnSurface = Color(0xFF161514),
    inversePrimary = TerracottaLight,
    error = Color(0xFFFF8E84),
    onError = Color(0xFF2B100E),
    errorContainer = Color(0xFF2B1917),
    onErrorContainer = Color(0xFFFF8E84),
)

private val Light = lightColorScheme(
    primary = TerracottaLight,
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFF7E6DF),
    onPrimaryContainer = Color(0xFF8C351A),
    secondary = Color(0xFF383735),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFEAE9E5),
    onSecondaryContainer = Color(0xFF161514),
    tertiary = Color(0xFF754406),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFEF4DE),
    onTertiaryContainer = Color(0xFF754406),
    background = Color(0xFFEEEDE9),
    onBackground = Color(0xFF161514),
    surface = Color(0xFFEEEDE9),
    onSurface = Color(0xFF161514),
    surfaceVariant = Color(0xFFF3F2EF),
    onSurfaceVariant = Color(0xFF5E5D59),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFAFAF9),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFF3F2EF),
    surfaceContainerHighest = Color(0xFFEAE9E5),
    outline = Color(0xFF8B8A84),
    outlineVariant = Color(0xFFE5E4E0),
    inverseSurface = Color(0xFF222220),
    inverseOnSurface = Color(0xFFFAFAF9),
    inversePrimary = TerracottaDark,
    error = Color(0xFF8F2214),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFBE9E5),
    onErrorContainer = Color(0xFF8F2214),
)

private val Type = Typography().let { base ->
    fun TextStyle.tight(weight: FontWeight, spacing: Double = 0.0) = copy(fontWeight = weight, letterSpacing = spacing.sp)
    Typography(
        displaySmall = base.displaySmall.tight(FontWeight.Bold, -0.5),
        headlineMedium = base.headlineMedium.tight(FontWeight.Bold, -0.4),
        headlineSmall = base.headlineSmall.tight(FontWeight.Bold, -0.3),
        titleLarge = base.titleLarge.tight(FontWeight.Bold, -0.25),
        titleMedium = base.titleMedium.tight(FontWeight.SemiBold, -0.1),
        titleSmall = base.titleSmall.tight(FontWeight.SemiBold),
        bodyLarge = base.bodyLarge,
        bodyMedium = base.bodyMedium,
        bodySmall = base.bodySmall,
        labelLarge = base.labelLarge.tight(FontWeight.SemiBold),
        labelMedium = base.labelMedium.tight(FontWeight.SemiBold),
        labelSmall = base.labelSmall.tight(FontWeight.SemiBold),
    )
}

private val Round = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(22.dp),
)

/** What the theme adds to Material's own: mineral avatar pigments, semantic status accents, and mono face. */
@Immutable
class OsmExtras(
    val dark: Boolean,
    val cta: Color,
    val onCta: Color,
    val login: Color,
    val loginTint: Color,
    val note: Color,
    val noteTint: Color,
    val card: Color,
    val cardTint: Color,
    val identity: Color,
    val identityTint: Color,
    val avatarRing: Color,
    val favorite: Color,
    val attentionBadge: Color,
    val onAttentionBadge: Color,
    val good: Color,
    val warnBorder: Color,
    val errorBorder: Color,
    val mono: FontFamily = FontFamily.Monospace,
)

private val DarkMineralPigments = listOf(
    Color(0xFF2A223D) to Color(0xFFC7B8F0), // violet
    Color(0xFF33221C) to Color(0xFFF0A486), // clay
    Color(0xFF1D293B) to Color(0xFF9EC5EF), // cobalt
    Color(0xFF1C2C24) to Color(0xFF96D4B3), // forest
    Color(0xFF232732) to Color(0xFFB8C7E0), // slate
    Color(0xFF1A2C2C) to Color(0xFF8AD3CF), // teal
)

private val LightMineralPigments = listOf(
    Color(0xFFEFEAF8) to Color(0xFF523B8C), // violet
    Color(0xFFF7EAE4) to Color(0xFF94391C), // clay
    Color(0xFFE7EFF9) to Color(0xFF1D4D82), // cobalt
    Color(0xFFE6F2EB) to Color(0xFF1B5C3B), // forest
    Color(0xFFEBEDF2) to Color(0xFF2F3B52), // slate
    Color(0xFFE5F2F1) to Color(0xFF175C58), // teal
)

private val DarkExtras = OsmExtras(
    dark = true,
    cta = Color(0xFFB44B2C), onCta = Color(0xFFFFFFFF), // fired terracotta CTA (>= 5.2:1 with white)
    login = Color(0xFFF0A486), loginTint = Color(0xFF33221C),
    note = Color(0xFF96D4B3), noteTint = Color(0xFF1C2C24),
    card = Color(0xFF9EC5EF), cardTint = Color(0xFF1D293B),
    identity = Color(0xFFC7B8F0), identityTint = Color(0xFF2A223D),
    avatarRing = Color(0x14FFFFFF),
    favorite = Color(0xFFE8B84B),
    attentionBadge = Color(0xFFE0A43B),
    onAttentionBadge = Color(0xFF141414),
    good = Color(0xFF51C878),
    warnBorder = Color(0xFF5A4421),
    errorBorder = Color(0xFF8F423B),
)

private val LightExtras = OsmExtras(
    dark = false,
    cta = Color(0xFFA84426), onCta = Color(0xFFFFFFFF), // deep terracotta CTA (>= 5.9:1 with white)
    login = Color(0xFF94391C), loginTint = Color(0xFFF7EAE4),
    note = Color(0xFF1B5C3B), noteTint = Color(0xFFE6F2EB),
    card = Color(0xFF1D4D82), cardTint = Color(0xFFE7EFF9),
    identity = Color(0xFF523B8C), identityTint = Color(0xFFEFEAF8),
    avatarRing = Color(0x0F000000),
    favorite = Color(0xFF946200),
    attentionBadge = Color(0xFFA36200),
    onAttentionBadge = Color(0xFFFFFFFF),
    good = Color(0xFF20884E),
    warnBorder = Color(0xFFE4C17A),
    errorBorder = Color(0xFFE4ACA1),
)

val LocalOsm = staticCompositionLocalOf { DarkExtras }

val MaterialTheme.osm: OsmExtras
    @Composable get() = LocalOsm.current

/** The tint behind an item's icon and the colour of the icon, by kind. */
@Composable
fun kindColors(kind: ItemKind): Pair<Color, Color> {
    val osm = MaterialTheme.osm
    return when (kind) {
        ItemKind.LOGIN -> osm.loginTint to osm.login
        ItemKind.SECURE_NOTE -> osm.noteTint to osm.note
        ItemKind.CARD -> osm.cardTint to osm.card
        ItemKind.IDENTITY -> osm.identityTint to osm.identity
    }
}

/** Deterministic curated mineral pigment (tint to ink) matching Desktop and iOS. */
@Composable
fun avatarColors(title: String, kind: ItemKind): Pair<Color, Color> {
    val osm = MaterialTheme.osm
    return when (kind) {
        ItemKind.SECURE_NOTE -> osm.noteTint to osm.note
        ItemKind.CARD -> osm.cardTint to osm.card
        ItemKind.IDENTITY -> osm.identityTint to osm.identity
        ItemKind.LOGIN -> {
            val key = title.trim().lowercase()
            var hash = 5381
            for (ch in key) {
                hash = hash * 31 + ch.code
            }
            val palette = if (osm.dark) DarkMineralPigments else LightMineralPigments
            palette[(hash.toUInt() % palette.size.toUInt()).toInt()]
        }
    }
}

@Composable
fun OsmTheme(dark: Boolean = AppTheme.isDark(isSystemInDarkTheme()), content: @Composable () -> Unit) {
    val context = LocalContext.current
    LaunchedEffect(dark) {
        val activity = context as? ComponentActivity ?: return@LaunchedEffect
        val style = if (dark) {
            SystemBarStyle.dark(AndroidColor.TRANSPARENT)
        } else {
            SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
        }
        activity.enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
    }
    val scheme: ColorScheme = if (dark) Dark else Light
    androidx.compose.runtime.CompositionLocalProvider(LocalOsm provides if (dark) DarkExtras else LightExtras) {
        MaterialTheme(colorScheme = scheme, typography = Type, shapes = Round, content = content)
    }
}
