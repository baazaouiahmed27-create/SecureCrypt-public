package com.securecrypt.app

import android.graphics.Bitmap
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp

@Composable
fun ImageScreen(onUse: (Bitmap) -> Unit) {
    val ctx = LocalContext.current
    val job = rememberJob()
    var original by remember { mutableStateOf<Bitmap?>(null) }
    var work by remember { mutableStateOf<Bitmap?>(null) }
    var adj by remember { mutableStateOf(Adjust()) }
    var pending by remember { mutableStateOf<((Uri) -> Unit)?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u != null) try {
            val b = ctx.loadBitmap(u); original = b; work = b; adj = Adjust(); job.clear()
        } catch (e: Throwable) { job.fail(errMsg(e)) }
    }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("image/png")) { u ->
        if (u != null) pending?.invoke(u)
        pending = null
    }

    Page {
        Intro(stringResource(R.string.image_intro_title), stringResource(R.string.image_intro_body))
        OutlineButton(if (work == null) stringResource(R.string.image_choose_to_edit) else stringResource(R.string.change_image), { picker.launch(arrayOf("image/*")) },
            Modifier.fillMaxWidth(), AppIcons.Image)
        val b = work
        if (b != null) {
            val img = remember(b) { b.asImageBitmap() }
            Image(
                img, null,
                Modifier.fillMaxWidth().heightIn(max = 340.dp).clip(MaterialTheme.shapes.large),
                contentScale = ContentScale.Fit,
                colorFilter = ColorFilter.colorMatrix(ColorMatrix(ImageTools.matrix(adj)))
            )
            Section(stringResource(R.string.image_section_transform)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TonalButton(stringResource(R.string.image_rotate), { work = ImageTools.rotate90(b) })
                    TonalButton(stringResource(R.string.image_flip), { work = ImageTools.flipH(b) })
                    TextButton({ work = original; adj = Adjust() }) { Text(stringResource(R.string.image_reset)) }
                }
                Text(stringResource(R.string.image_crop_center), style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton({ work = ImageTools.cropCenter(b, 1, 1) }) { Text("1:1") }
                    OutlinedButton({ work = ImageTools.cropCenter(b, 4, 3) }) { Text("4:3") }
                    OutlinedButton({ work = ImageTools.cropCenter(b, 16, 9) }) { Text("16:9") }
                }
            }
            Section(stringResource(R.string.image_section_colors)) {
                Text(stringResource(R.string.image_brightness))
                Slider(adj.brightness, { adj = adj.copy(brightness = it) }, valueRange = -100f..100f)
                Text(stringResource(R.string.image_contrast))
                Slider(adj.contrast, { adj = adj.copy(contrast = it) }, valueRange = 0.5f..1.5f)
                Text(stringResource(R.string.image_saturation))
                Slider(adj.saturation, { adj = adj.copy(saturation = it) }, valueRange = 0f..2f)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(adj.gray, { adj = adj.copy(gray = it) }); Text(stringResource(R.string.image_grayscale))
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                PrimaryButton(stringResource(R.string.image_save_png), {
                    val a = adj
                    pending = { out ->
                        job.run {
                            val r = ImageTools.apply(b, a)
                            ctx.contentResolver.openOutputStream(out)!!.use { r.compress(Bitmap.CompressFormat.PNG, 100, it) }
                            "✓ " + ctx.getString(R.string.image_saved)
                        }
                    }
                    saver.launch("edited.png")
                }, Modifier.weight(1f), AppIcons.Export)
                TonalButton(stringResource(R.string.image_to_hide), { onUse(ImageTools.apply(b, adj)) }, Modifier.weight(1f), AppIcons.EyeOff)
            }
        }
        Status(job)
    }
}
