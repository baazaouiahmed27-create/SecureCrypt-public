package com.securecrypt.app

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val DarkScheme = darkColorScheme(
    primary = Color(0xFF8FA8FF), onPrimary = Color(0xFF0B1230),
    primaryContainer = Color(0xFF26346B), onPrimaryContainer = Color(0xFFDDE4FF),
    secondary = Color(0xFF4FD1C5), onSecondary = Color(0xFF00201D),
    secondaryContainer = Color(0xFF123E3A), onSecondaryContainer = Color(0xFFB8F2EC),
    tertiary = Color(0xFFFFB86B), onTertiary = Color(0xFF2B1700),
    background = Color(0xFF0B0F17), onBackground = Color(0xFFE6E8EE),
    surface = Color(0xFF141A26), onSurface = Color(0xFFE6E8EE),
    surfaceVariant = Color(0xFF1D2535), onSurfaceVariant = Color(0xFFA9B0C3),
    outline = Color(0xFF3A4560), outlineVariant = Color(0xFF2A3347),
    error = Color(0xFFFF7B7B), onError = Color(0xFF3A0A0A),
    errorContainer = Color(0xFF4A1F27), onErrorContainer = Color(0xFFFFD9D9)
)

private val LightScheme = lightColorScheme(
    primary = Color(0xFF3A56D4), onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFDDE4FF), onPrimaryContainer = Color(0xFF0B1A5C),
    secondary = Color(0xFF00796B), onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCDEFE9), onSecondaryContainer = Color(0xFF00201D),
    tertiary = Color(0xFF9A5B00), onTertiary = Color(0xFFFFFFFF),
    background = Color(0xFFF4F6FC), onBackground = Color(0xFF151823),
    surface = Color(0xFFFFFFFF), onSurface = Color(0xFF151823),
    surfaceVariant = Color(0xFFE8ECF8), onSurfaceVariant = Color(0xFF4A5268),
    outline = Color(0xFFB5BCD2), outlineVariant = Color(0xFFDCE1F0),
    error = Color(0xFFC62828), onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6), onErrorContainer = Color(0xFF410002)
)

private val AppTypography = Typography(
    titleLarge = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.Bold),
    titleMedium = TextStyle(fontSize = 17.sp, fontWeight = FontWeight.SemiBold),
    titleSmall = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 21.sp),
    bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 18.sp),
    labelLarge = TextStyle(fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
)

@Composable
fun SecureCryptTheme(content: @Composable () -> Unit) = MaterialTheme(
    colorScheme = if (isSystemInDarkTheme()) DarkScheme else LightScheme,
    typography = AppTypography,
    shapes = Shapes(
        extraSmall = RoundedCornerShape(8.dp), small = RoundedCornerShape(12.dp),
        medium = RoundedCornerShape(16.dp), large = RoundedCornerShape(22.dp),
        extraLarge = RoundedCornerShape(28.dp)
    ),
    content = content
)
