package com.securecrypt.app

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp

// ---------------- هيكل الصفحة ----------------

@Composable
fun Page(content: @Composable ColumnScope.() -> Unit) =
    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp), content = content
    )

@Composable
fun Section(title: String, icon: ImageVector? = null, content: @Composable ColumnScope.() -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        shape = MaterialTheme.shapes.large, modifier = Modifier.fillMaxWidth()
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                if (icon != null) {
                    Box(
                        Modifier.size(32.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primaryContainer),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(icon, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.onPrimaryContainer)
                    }
                }
                Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            }
            content()
        }
    }
}

/** رأس الشاشة: عنوان + شرح قصير. */
@Composable
fun Intro(title: String, body: String) {
    Column(Modifier.padding(horizontal = 4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onBackground)
        Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

// ---------------- حالة العملية ----------------

@Composable
fun Status(job: Job) {
    if (job.busy) LinearProgressIndicator(Modifier.fillMaxWidth().clip(CircleShape))
    if (job.status.isNotEmpty() && !job.busy) {
        val err = job.isError
        val bg = if (err) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer
        val fg = if (err) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSecondaryContainer
        Box(Modifier.fillMaxWidth().clip(MaterialTheme.shapes.medium).background(bg).padding(14.dp)) {
            Text(job.status, color = fg, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
fun Note(text: String, warn: Boolean = false) =
    Text(
        text, style = MaterialTheme.typography.bodySmall,
        color = if (warn) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant
    )

// ---------------- حقول وأزرار ----------------

@Composable
fun PwField(label: String, value: String, onValue: (String) -> Unit, show: Boolean) =
    OutlinedTextField(
        value = value, onValueChange = onValue, label = { Text(label) }, singleLine = true,
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(autoCorrect = false), modifier = Modifier.fillMaxWidth()
    )

/** شريط قوة كلمة السر (تقدير تقريبي). */
@Composable
fun StrengthMeter(pw: String) {
    if (pw.isEmpty()) return
    val s = PasswordTools.strength(pw)
    val color = when (s.level) {
        0, 1 -> MaterialTheme.colorScheme.error
        2 -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.secondary
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        LinearProgressIndicator(
            progress = { (s.level + 1) / 5f }, color = color,
            trackColor = MaterialTheme.colorScheme.surfaceVariant,
            modifier = Modifier.fillMaxWidth().height(6.dp).clip(CircleShape)
        )
        Text(
            stringResource(R.string.comp_strength, PasswordTools.LABELS[s.level], s.bits),
            style = MaterialTheme.typography.bodySmall, color = color
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun Chips(options: List<String>, selected: Int, onSelect: (Int) -> Unit) =
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        options.forEachIndexed { i, t -> FilterChip(selected == i, { onSelect(i) }, label = { Text(t) }) }
    }

@Composable
fun BtnContent(text: String, icon: ImageVector?) {
    if (icon != null) {
        Icon(icon, null, Modifier.size(18.dp))
        Spacer(Modifier.size(8.dp))
    }
    Text(text)
}

@Composable
fun PrimaryButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, icon: ImageVector? = null, enabled: Boolean = true) =
    Button(onClick, modifier.height(50.dp), enabled = enabled, shape = MaterialTheme.shapes.medium) { BtnContent(text, icon) }

@Composable
fun TonalButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, icon: ImageVector? = null, enabled: Boolean = true) =
    FilledTonalButton(onClick, modifier.height(50.dp), enabled = enabled, shape = MaterialTheme.shapes.medium) { BtnContent(text, icon) }

@Composable
fun OutlineButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, icon: ImageVector? = null, enabled: Boolean = true) =
    OutlinedButton(onClick, modifier.height(48.dp), enabled = enabled, shape = MaterialTheme.shapes.medium) { BtnContent(text, icon) }

@Composable
fun SmallTextButton(text: String, onClick: () -> Unit, icon: ImageVector? = null, danger: Boolean = false) =
    TextButton(
        onClick,
        colors = androidx.compose.material3.ButtonDefaults.textButtonColors(
            contentColor = if (danger) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
        )
    ) { BtnContent(text, icon) }

@Composable
fun ResultBox(text: String, onCopy: () -> Unit) {
    OutlinedTextField(text, {}, readOnly = true, minLines = 3, maxLines = 8, modifier = Modifier.fillMaxWidth())
    OutlineButton(stringResource(R.string.comp_copy_result), onCopy, icon = AppIcons.Copy)
}

/** وسم صغير ملوّن (مثل نوع المفتاح). */
@Composable
fun Tag(text: String, color: Color = MaterialTheme.colorScheme.primary) =
    Text(
        text, style = MaterialTheme.typography.bodySmall, color = color,
        modifier = Modifier.clip(CircleShape).background(color.copy(alpha = 0.14f)).padding(horizontal = 10.dp, vertical = 3.dp),
        fontWeight = FontWeight.SemiBold
    )
