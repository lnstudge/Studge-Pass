package com.studge.pass.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import com.studge.pass.design.StudgeColors
import com.studge.pass.design.StudgeColorsDark
import com.studge.pass.design.StudgeType

// Material3 wiring of the shared @studge/design tokens (design/compose/*.kt,
// copied into this source set by scripts/android-build.ps1). No colour or size
// is hard-coded in screens; everything comes from these objects.

private val LightScheme = lightColorScheme(
    primary = StudgeColors.colorAccent,
    onPrimary = StudgeColors.colorAccentFg,
    primaryContainer = StudgeColors.colorAccentSubtle,
    onPrimaryContainer = StudgeColors.colorFg,
    background = StudgeColors.colorBg,
    onBackground = StudgeColors.colorFg,
    surface = StudgeColors.colorBgRaised,
    onSurface = StudgeColors.colorFg,
    surfaceVariant = StudgeColors.colorAccentSubtle,
    onSurfaceVariant = StudgeColors.colorFgMuted,
    outline = StudgeColors.colorBorder,
    error = StudgeColors.colorCritical,
    onError = StudgeColors.colorCriticalFg,
)

private val DarkScheme = darkColorScheme(
    primary = StudgeColorsDark.colorAccent,
    onPrimary = StudgeColorsDark.colorAccentFg,
    primaryContainer = StudgeColorsDark.colorAccentSubtle,
    onPrimaryContainer = StudgeColorsDark.colorFg,
    background = StudgeColorsDark.colorBg,
    onBackground = StudgeColorsDark.colorFg,
    surface = StudgeColorsDark.colorBgRaised,
    onSurface = StudgeColorsDark.colorFg,
    surfaceVariant = StudgeColorsDark.colorAccentSubtle,
    onSurfaceVariant = StudgeColorsDark.colorFgMuted,
    outline = StudgeColorsDark.colorBorder,
    error = StudgeColorsDark.colorCritical,
    onError = StudgeColorsDark.colorCriticalFg,
)

private fun textStyle(size: androidx.compose.ui.unit.TextUnit, weight: Int, lineHeight: Double): TextStyle =
    TextStyle(
        fontSize = size,
        fontWeight = FontWeight(weight),
        lineHeight = androidx.compose.ui.unit.TextUnit(size.value * lineHeight.toFloat(), size.type),
    )

private val StudgeTypography = Typography(
    bodyLarge = textStyle(StudgeType.fontSizeMd, StudgeType.fontWeightRegular, StudgeType.fontLineHeightNormal),
    bodyMedium = textStyle(StudgeType.fontSizeSm, StudgeType.fontWeightRegular, StudgeType.fontLineHeightNormal),
    bodySmall = textStyle(StudgeType.fontSizeXs, StudgeType.fontWeightRegular, StudgeType.fontLineHeightNormal),
    titleLarge = textStyle(StudgeType.fontSizeXl, StudgeType.fontWeightSemibold, StudgeType.fontLineHeightTight),
    titleMedium = textStyle(StudgeType.fontSizeLg, StudgeType.fontWeightSemibold, StudgeType.fontLineHeightTight),
    headlineMedium = textStyle(StudgeType.fontSize2xl, StudgeType.fontWeightBold, StudgeType.fontLineHeightTight),
    labelLarge = textStyle(StudgeType.fontSizeSm, StudgeType.fontWeightMedium, StudgeType.fontLineHeightNormal),
)

@Composable
fun StudgeTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkScheme else LightScheme,
        typography = StudgeTypography,
        content = content,
    )
}
