package com.studge.pass.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import com.studge.pass.design.StudgeColors
import com.studge.pass.design.StudgeColorsDark
import com.studge.pass.design.StudgeType

// Material3 wiring of the shared @studge/design tokens (design/compose/*.kt,
// copied into this source set by scripts/android-build.ps1). No colour or size
// is hard-coded in screens; everything comes from these objects.

// `primary` doubles as text colour in Material (text and outlined buttons), and
// lime text on paper is unreadable, so it maps to accentText. The lime fill is
// `primaryContainer`, used by PrimaryButton and the floating action button.
private val LightScheme = lightColorScheme(
    primary = StudgeColors.colorAccentText,
    onPrimary = StudgeColors.colorBgRaised,
    primaryContainer = StudgeColors.colorAccent,
    onPrimaryContainer = StudgeColors.colorAccentFg,
    secondaryContainer = StudgeColors.colorAccentSubtle,
    onSecondaryContainer = StudgeColors.colorFg,
    background = StudgeColors.colorBg,
    onBackground = StudgeColors.colorFg,
    surface = StudgeColors.colorBg,
    onSurface = StudgeColors.colorFg,
    surfaceVariant = StudgeColors.colorBgSunken,
    onSurfaceVariant = StudgeColors.colorFgMuted,
    surfaceContainerLowest = StudgeColors.colorBgRaised,
    surfaceContainerLow = StudgeColors.colorBgRaised,
    surfaceContainer = StudgeColors.colorBgRaised,
    surfaceContainerHigh = StudgeColors.colorBgRaised,
    surfaceContainerHighest = StudgeColors.colorBgSunken,
    outline = StudgeColors.colorBorder,
    outlineVariant = StudgeColors.colorLine,
    error = StudgeColors.colorCritical,
    onError = StudgeColors.colorCriticalFg,
)

private val DarkScheme = darkColorScheme(
    primary = StudgeColorsDark.colorAccentText,
    onPrimary = StudgeColorsDark.colorAccentFg,
    primaryContainer = StudgeColorsDark.colorAccent,
    onPrimaryContainer = StudgeColorsDark.colorAccentFg,
    secondaryContainer = StudgeColorsDark.colorAccentSubtle,
    onSecondaryContainer = StudgeColorsDark.colorFg,
    background = StudgeColorsDark.colorBg,
    onBackground = StudgeColorsDark.colorFg,
    surface = StudgeColorsDark.colorBg,
    onSurface = StudgeColorsDark.colorFg,
    surfaceVariant = StudgeColorsDark.colorBgSunken,
    onSurfaceVariant = StudgeColorsDark.colorFgMuted,
    surfaceContainerLowest = StudgeColorsDark.colorBgRaised,
    surfaceContainerLow = StudgeColorsDark.colorBgRaised,
    surfaceContainer = StudgeColorsDark.colorBgRaised,
    surfaceContainerHigh = StudgeColorsDark.colorBgRaised,
    surfaceContainerHighest = StudgeColorsDark.colorBgSunken,
    outline = StudgeColorsDark.colorBorder,
    outlineVariant = StudgeColorsDark.colorLine,
    error = StudgeColorsDark.colorCritical,
    onError = StudgeColorsDark.colorCriticalFg,
)

private val StudgeShapes = Shapes(
    extraSmall = RoundedCornerShape(StudgeColors.radiusS),
    small = RoundedCornerShape(StudgeColors.radiusS),
    medium = RoundedCornerShape(StudgeColors.radiusM),
    large = RoundedCornerShape(StudgeColors.radiusL),
    extraLarge = RoundedCornerShape(StudgeColors.radiusXl),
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
        shapes = StudgeShapes,
        typography = StudgeTypography,
        content = content,
    )
}

/** The one main action on a screen: lime with ink text, 56 dp tall. */
@Composable
fun PrimaryButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    content: @Composable RowScope.() -> Unit,
) {
    Button(
        onClick = onClick,
        modifier = modifier.heightIn(min = StudgeColors.space10 + StudgeColors.space4),
        enabled = enabled,
        shape = MaterialTheme.shapes.medium,
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
        ),
        content = content,
    )
}
