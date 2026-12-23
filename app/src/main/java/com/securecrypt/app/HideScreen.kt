package com.securecrypt.app

import android.graphics.Bitmap
import android.net.Uri
import android.os.Build
import java.io.OutputStream
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp

private const val MAX_HIDE_FILE = 48 * 1024 * 1024

@Composable
fun HideScreen(ring: KeyRing, cover: Bitmap?, onCover: (Bitmap?) -> Unit) {
    val ctx = LocalContext.current
    val job = rememberJob()
    val hideSec = remember { SecretState(Method.NONE) }
    val revealSec = remember { SecretState() }

    var kind by rememberSaveable { mutableIntStateOf(0) }       // 0 داخل صورة | 1 داخل نص
    var act by rememberSaveable { mutableIntStateOf(0) }        // 0 إخفاء | 1 كشف
    var what by rememberSaveable { mutableIntStateOf(0) }       // 0 نص | 1 ملف  (للإخفاء في الصورة)
    var depth by rememberSaveable { mutableIntStateOf(0) }      // 0..2 => 1..3 بت لكل قناة
    var visible by rememberSaveable { mutableStateOf("") }
    var secret by rememberSaveable { mutableStateOf("") }
    var pasted by rememberSaveable { mutableStateOf("") }
    var result by rememberSaveable { mutableStateOf("") }

    var hideFileUri by remember { mutableStateOf<Uri?>(null) }
    var hideFileName by remember { mutableStateOf("") }
    var hideFileSize by remember { mutableStateOf(-1L) }
    var stego by remember { mutableStateOf<Bitmap?>(null) }

    var revealImg by remember { mutableStateOf<Bitmap?>(null) }
    var foundBytes by remember { mutableStateOf<ByteArray?>(null) }
    var foundInfo by remember { mutableStateOf<PayloadInfo?>(null) }
    var revealedFile by remember { mutableStateOf<HiddenFile?>(null) }
    var pending by remember { mutableStateOf<((Uri) -> Unit)?>(null) }

    val bpc = depth + 1

    val coverPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u != null) try { onCover(ctx.loadBitmap(u)); stego = null; job.clear() } catch (e: Throwable) { job.fail(errMsg(e)) }
    }
    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u != null) { hideFileUri = u; hideFileName = ctx.displayName(u); hideFileSize = ctx.fileSize(u); stego = null; job.clear() }
    }
    val revealPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u != null) try {
            val b = ctx.loadBitmap(u)
            revealImg = b; foundBytes = null; foundInfo = null; revealedFile = null; result = ""
            job.run {
                val bytes = ImageStego.extract(b)
                val info = Payload.inspect(bytes)
                foundBytes = bytes; foundInfo = info
                val what2 = if (info.kind == Kind.FILE) ctx.getString(R.string.kind_file) else ctx.getString(R.string.kind_text)
                val sch = info.scheme
                "✓ " + if (sch != null) ctx.getString(R.string.hide_found_protected, what2, schemeLabel(sch)) else ctx.getString(R.string.hide_found_plain, what2)
            }
        } catch (e: Throwable) { job.fail(errMsg(e)) }
    }
    val pngSaver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("image/png")) { u ->
        if (u != null) pending?.invoke(u)
        pending = null
    }
    val anySaver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { u ->
        if (u != null) pending?.invoke(u)
        pending = null
    }

    // نص داخل نص: نكتشف الحماية عند اللصق
    val textInfo: PayloadInfo? = remember(pasted) { try { if (pasted.isEmpty()) null else TextStego.inspect(pasted) } catch (e: Exception) { null } }
    LaunchedEffect(textInfo?.scheme) { textInfo?.scheme?.let { revealSec.applyHint(it, ring) } }
    LaunchedEffect(foundInfo?.scheme) { foundInfo?.scheme?.let { revealSec.applyHint(it, ring) } }

    fun chooseDepth(d: Int) { depth = d; stego = null }

    // حفظ مباشر في «التنزيلات» (أندرويد 10+)، وعلى الأقدم يُفتح منتقي الملفات
    fun saveDownloads(name: String, mime: String, write: (OutputStream) -> Unit) {
        if (Build.VERSION.SDK_INT >= 29) {
            job.run { val n = ctx.saveToDownloads(name, mime, write); "✓ " + ctx.getString(R.string.hide_saved_downloads, n) }
        } else {
            pending = { out -> job.run { ctx.contentResolver.openOutputStream(out)!!.use(write); "✓ " + ctx.getString(R.string.saved) } }
            (if (mime == "image/png") pngSaver else anySaver).launch(name)
        }
    }

    fun shareOut(name: String, mime: String, write: (OutputStream) -> Unit) {
        job.run { ctx.shareFile(name, mime, write); "✓ " + ctx.getString(R.string.hide_choose_app) }
    }

    Page {
        Intro(stringResource(R.string.hide_intro_title), stringResource(R.string.hide_intro_body))
        Section(stringResource(R.string.hide_section_what), AppIcons.EyeOff) {
            Chips(listOf(stringResource(R.string.hide_kind_image), stringResource(R.string.hide_kind_text)), kind) { kind = it; job.clear() }
            Chips(listOf(stringResource(R.string.hide_act_hide), stringResource(R.string.hide_act_reveal)), act) { act = it; job.clear() }
        }

        // ---------- نص داخل نص ----------
        if (kind == 1 && act == 0) {
            Section(stringResource(R.string.hide_section_text_in_word)) {
                OutlinedTextField(visible, { visible = it }, label = { Text(stringResource(R.string.hide_visible_text)) }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(secret, { secret = it }, label = { Text(stringResource(R.string.hide_secret_text_example)) }, modifier = Modifier.fillMaxWidth())
            }
            Section(stringResource(R.string.hide_section_protect_optional), AppIcons.Key) {
                SecretPicker(hideSec, ring, encrypting = true, allowNone = true)
            }
            PrimaryButton(stringResource(R.string.hide_btn_hide), {
                if (visible.isEmpty() || secret.isEmpty()) { job.fail(ctx.getString(R.string.hide_err_fill_both)) } else try {
                    val enc = hideSec.toEnc(ring, confirm = true)
                    val v = visible; val s = secret
                    job.run { result = TextStego.hide(v, s, enc); "✓ " + ctx.getString(R.string.hide_text_done, v) }
                } catch (e: Throwable) { job.fail(errMsg(e)) }
            }, Modifier.fillMaxWidth(), AppIcons.EyeOff, enabled = !job.busy)
            Status(job)
            if (result.isNotEmpty()) Section(stringResource(R.string.hide_result_looks_like)) {
                OutlinedTextField(result, {}, readOnly = true, modifier = Modifier.fillMaxWidth())
                OutlineButton(stringResource(R.string.copy), { ctx.copySensitive(result) }, icon = AppIcons.Copy)
                Note(stringResource(R.string.hide_note_invisible_stripped))
            }
        }

        if (kind == 1 && act == 1) {
            Section(stringResource(R.string.hide_section_reveal_text)) {
                OutlinedTextField(pasted, { pasted = it; result = "" }, label = { Text(stringResource(R.string.hide_paste_text_here)) }, minLines = 2, modifier = Modifier.fillMaxWidth())
                textInfo?.scheme?.let { Note(stringResource(R.string.hide_hidden_text_protected, schemeLabel(it))) }
            }
            if (textInfo?.scheme != null) Section(stringResource(R.string.protection), AppIcons.Key) {
                SecretPicker(revealSec, ring, encrypting = false, hint = textInfo.scheme)
            }
            PrimaryButton(stringResource(R.string.hide_btn_reveal), {
                try {
                    val dec = if (textInfo?.scheme != null) revealSec.toDec(ring) else null
                    val t = pasted
                    job.run { result = TextStego.reveal(t, dec); "✓ " + ctx.getString(R.string.hide_hidden_text_found) }
                } catch (e: Throwable) { job.fail(errMsg(e)) }
            }, Modifier.fillMaxWidth(), AppIcons.EyeOff, enabled = !job.busy)
            Status(job)
            if (result.isNotEmpty()) Section(stringResource(R.string.hidden_text_title)) {
                Text(result, style = MaterialTheme.typography.titleMedium)
                OutlineButton(stringResource(R.string.copy), { ctx.copySensitive(result) }, icon = AppIcons.Copy)
            }
        }

        // ---------- إخفاء داخل صورة ----------
        if (kind == 0 && act == 0) {
            Section(stringResource(R.string.hide_section_cover), AppIcons.Image) {
                OutlineButton(if (cover == null) stringResource(R.string.choose_image) else stringResource(R.string.change_image), { coverPicker.launch(arrayOf("image/*")) },
                    Modifier.fillMaxWidth(), AppIcons.Image)
                cover?.let {
                    val img = remember(it) { it.asImageBitmap() }
                    Image(img, null, Modifier.fillMaxWidth().heightIn(max = 220.dp).clip(MaterialTheme.shapes.medium), contentScale = ContentScale.Fit)
                    Note(stringResource(R.string.hide_dimensions, it.width, it.height))
                }
                Text(stringResource(R.string.hide_depth), style = MaterialTheme.typography.bodyMedium)
                Chips(listOf(stringResource(R.string.hide_depth_1), stringResource(R.string.hide_depth_2), stringResource(R.string.hide_depth_3)), depth) { chooseDepth(it) }
                cover?.let {
                    Note(stringResource(R.string.hide_capacity, humanSize(ImageStego.capacity(it, bpc).toLong())) +
                        stringResource(if (bpc > 1) R.string.hide_capacity_deeper else R.string.hide_capacity_stealthiest))
                }
            }
            Section(stringResource(R.string.hide_section_what_hide), AppIcons.File) {
                Chips(listOf(stringResource(R.string.kind_text_cap), stringResource(R.string.kind_file_cap)), what) { what = it; stego = null }
                if (what == 0) {
                    OutlinedTextField(secret, { secret = it; stego = null }, label = { Text(stringResource(R.string.hidden_text_title)) }, minLines = 3, modifier = Modifier.fillMaxWidth())
                } else {
                    OutlineButton(if (hideFileName.isEmpty()) stringResource(R.string.choose_file) else hideFileName, { filePicker.launch(arrayOf("*/*")) },
                        Modifier.fillMaxWidth(), AppIcons.File)
                    if (hideFileSize >= 0) {
                        val cap = cover?.let { ImageStego.capacity(it, bpc) }
                        val over = cap != null && hideFileSize > cap
                        Note(stringResource(R.string.hide_file_size, humanSize(hideFileSize)) +
                            (cap?.let { stringResource(R.string.hide_file_size_of, humanSize(it.toLong())) } ?: "") +
                            (if (over) stringResource(R.string.hide_file_too_big) else ""), warn = over)
                    }
                }
            }
            Section(stringResource(R.string.hide_section_protection), AppIcons.Key) {
                SecretPicker(hideSec, ring, encrypting = true, allowNone = true)
                if (hideSec.method == Method.NONE) Note(stringResource(R.string.hide_note_no_protection), warn = true)
            }
            PrimaryButton(stringResource(R.string.hide_btn_hide_in_image), {
                val c = cover
                if (c == null) { job.fail(ctx.getString(R.string.hide_err_choose_cover)) }
                else if (what == 0 && secret.isEmpty()) { job.fail(ctx.getString(R.string.hide_err_write_secret)) }
                else if (what == 1 && hideFileUri == null) { job.fail(ctx.getString(R.string.hide_err_choose_file_to_hide)) }
                else try {
                    val enc = hideSec.toEnc(ring, confirm = true)
                    val s = secret; val uri = hideFileUri; val nm = hideFileName; val w = what; val d = bpc
                    job.run {
                        val payload = if (w == 0) Payload.packText(s, enc)
                        else Payload.packFile(nm, ctx.readBytes(uri!!, MAX_HIDE_FILE), enc)
                        stego = ImageStego.embed(c, payload, d, enc?.let { Crypto.stegoKey(it) })
                        "✓ " + ctx.getString(R.string.hide_done, humanSize(payload.size.toLong())) +
                            (if (enc != null) ctx.getString(R.string.hide_done_distributed) else "") + ctx.getString(R.string.hide_done_save_hint)
                    }
                } catch (e: Throwable) { job.fail(errMsg(e)) }
            }, Modifier.fillMaxWidth(), AppIcons.EyeOff, enabled = !job.busy)
            Status(job)
            stego?.let { b ->
                Section(stringResource(R.string.result), AppIcons.Image) {
                    val img = remember(b) { b.asImageBitmap() }
                    Image(img, null, Modifier.fillMaxWidth().heightIn(max = 200.dp).clip(MaterialTheme.shapes.medium), contentScale = ContentScale.Fit)
                    val writePng: (OutputStream) -> Unit = { o -> b.compress(Bitmap.CompressFormat.PNG, 100, o) }
                    PrimaryButton(stringResource(R.string.save_to_downloads), { saveDownloads("hidden_${stamp()}.png", "image/png", writePng) },
                        Modifier.fillMaxWidth(), AppIcons.Export, enabled = !job.busy)
                    TonalButton(stringResource(R.string.hide_share_as_file), { shareOut("hidden_${stamp()}.png", "application/octet-stream", writePng) },
                        Modifier.fillMaxWidth(), AppIcons.Export, enabled = !job.busy)
                    OutlineButton(stringResource(R.string.save_elsewhere), {
                        pending = { out -> job.run { ctx.contentResolver.openOutputStream(out)!!.use(writePng); "✓ " + ctx.getString(R.string.image_saved) } }
                        pngSaver.launch("hidden_${stamp()}.png")
                    }, Modifier.fillMaxWidth(), AppIcons.Export)
                    Note(stringResource(R.string.hide_note_send_as_file), warn = true)
                }
            }
        }

        // ---------- كشف من صورة ----------
        if (kind == 0 && act == 1) {
            Section(stringResource(R.string.hide_section_reveal_image), AppIcons.Image) {
                OutlineButton(stringResource(R.string.choose_the_image), { revealPicker.launch(arrayOf("image/*")) }, Modifier.fillMaxWidth(), AppIcons.Image)
                revealImg?.let {
                    val img = remember(it) { it.asImageBitmap() }
                    Image(img, null, Modifier.fillMaxWidth().heightIn(max = 200.dp).clip(MaterialTheme.shapes.medium), contentScale = ContentScale.Fit)
                }
            }
            val info = foundInfo
            if (info != null) {
                if (info.scheme != null) Section(stringResource(R.string.protection), AppIcons.Key) {
                    SecretPicker(revealSec, ring, encrypting = false, hint = info.scheme)
                }
                PrimaryButton(if (info.kind == Kind.FILE) stringResource(R.string.hide_btn_extract_file) else stringResource(R.string.hide_btn_reveal_text), {
                    val bytes = foundBytes
                    if (bytes != null) try {
                        val dec = if (info.scheme != null) revealSec.toDec(ring) else null
                        job.run {
                            if (info.kind == Kind.TEXT) {
                                result = Payload.unpackText(bytes, dec); revealedFile = null
                                "✓ " + ctx.getString(R.string.hide_text_revealed)
                            } else {
                                val f = Payload.unpackFile(bytes, dec)
                                revealedFile = f; result = ""
                                "✓ " + ctx.getString(R.string.hide_file_extracted, f.name, humanSize(f.data.size.toLong()))
                            }
                        }
                    } catch (e: Throwable) { job.fail(errMsg(e)) }
                }, Modifier.fillMaxWidth(), AppIcons.EyeOff, enabled = !job.busy)
            }
            if (info == null && revealImg != null) {
                Section(stringResource(R.string.hide_section_keyed_data), AppIcons.Key) {
                    Note(stringResource(R.string.hide_note_keyed_data))
                    SecretPicker(revealSec, ring, encrypting = false)
                }
                PrimaryButton(stringResource(R.string.hide_btn_search_reveal), {
                    val img = revealImg
                    if (img != null) try {
                        val dec = revealSec.toDec(ring) ?: throw AppError("hide_choose_protection")
                        job.run {
                            val bytes = ImageStego.extract(img, Crypto.stegoKey(dec))
                            val inf = Payload.inspect(bytes)
                            foundBytes = bytes; foundInfo = inf
                            if (inf.kind == Kind.TEXT) {
                                result = Payload.unpackText(bytes, dec); revealedFile = null
                                "✓ " + ctx.getString(R.string.hide_text_revealed)
                            } else {
                                val f = Payload.unpackFile(bytes, dec)
                                revealedFile = f; result = ""
                                "✓ " + ctx.getString(R.string.hide_file_extracted, f.name, humanSize(f.data.size.toLong()))
                            }
                        }
                    } catch (e: Throwable) { job.fail(errMsg(e)) }
                }, Modifier.fillMaxWidth(), AppIcons.EyeOff, enabled = !job.busy)
            }
            Status(job)
            if (result.isNotEmpty()) Section(stringResource(R.string.hidden_text_title)) {
                Text(result, style = MaterialTheme.typography.titleMedium)
                OutlineButton(stringResource(R.string.copy), { ctx.copySensitive(result) }, icon = AppIcons.Copy)
            }
            revealedFile?.let { f ->
                Section(stringResource(R.string.hide_section_extracted_file), AppIcons.File) {
                    Text(f.name, style = MaterialTheme.typography.titleMedium)
                    Note(humanSize(f.data.size.toLong()))
                    val writeFile: (OutputStream) -> Unit = { o -> o.write(f.data) }
                    PrimaryButton(stringResource(R.string.save_to_downloads), { saveDownloads(f.name, mimeFor(f.name), writeFile) },
                        Modifier.fillMaxWidth(), AppIcons.Export, enabled = !job.busy)
                    TonalButton(stringResource(R.string.share), { shareOut(f.name, mimeFor(f.name), writeFile) },
                        Modifier.fillMaxWidth(), AppIcons.Export, enabled = !job.busy)
                    OutlineButton(stringResource(R.string.save_elsewhere), {
                        pending = { out -> job.run { ctx.contentResolver.openOutputStream(out)!!.use(writeFile); "✓ " + ctx.getString(R.string.crypto_file_saved) } }
                        anySaver.launch(f.name)
                    }, Modifier.fillMaxWidth(), AppIcons.Export)
                }
            }
        }
    }
}
