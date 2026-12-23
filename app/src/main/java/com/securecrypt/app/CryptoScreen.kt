package com.securecrypt.app

import android.net.Uri
import java.io.File
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.ui.Alignment
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp

@Composable
fun CryptoScreen(ring: KeyRing) {
    val ctx = LocalContext.current
    val job = rememberJob()
    val sec = remember { SecretState() }
    var mode by rememberSaveable { mutableIntStateOf(0) }
    var input by rememberSaveable { mutableStateOf("") }
    var output by rememberSaveable { mutableStateOf("") }
    var fileUri by remember { mutableStateOf<Uri?>(null) }
    var fileName by rememberSaveable { mutableStateOf("") }
    var fileInfo by remember { mutableStateOf<EncInfo?>(null) }
    var pending by remember { mutableStateOf<((Uri) -> Unit)?>(null) }
    var randomName by rememberSaveable { mutableStateOf(false) }
    var decTemp by remember { mutableStateOf<File?>(null) }     // نتيجة فك التشفير بعد التحقق الكامل
    var decName by remember { mutableStateOf("") }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u != null) {
            fileUri = u; fileName = ctx.displayName(u); job.clear(); decTemp?.delete(); decTemp = null
            fileInfo = try { ctx.contentResolver.openInputStream(u)!!.use { Crypto.peek(it) } } catch (e: Exception) { null }
        }
    }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { u ->
        if (u != null) pending?.invoke(u)
        pending = null
    }

    val decSaver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { u ->
        val t = decTemp
        if (u != null && t != null) job.run {
            try {
                t.inputStream().use { i -> ctx.contentResolver.openOutputStream(u)!!.use { o -> i.copyTo(o) } }
            } finally { t.delete(); decTemp = null }
            "✓ " + ctx.getString(R.string.crypto_file_saved)
        }
    }

    // نكتشف طريقة الحماية من الترويسة ونقترحها تلقائياً
    val hint: Scheme? = if (mode == 0) remember(input) { Crypto.schemeOfText(input) } else fileInfo?.scheme
    LaunchedEffect(hint) { hint?.let { sec.applyHint(it, ring) } }

    fun encrypt() {
        val secret = try { sec.toEnc(ring, confirm = true) } catch (e: Throwable) { job.fail(errMsg(e)); return } ?: return
        if (mode == 0) {
            if (input.isEmpty()) { job.fail(ctx.getString(R.string.crypto_err_write_text)); return }
            val t = input
            job.run { output = Crypto.encryptText(t, secret); "✓ " + ctx.getString(R.string.crypto_text_encrypted) }
        } else {
            val src = fileUri ?: run { job.fail(ctx.getString(R.string.err_choose_file)); return }
            val ext = if (fileName.contains('.')) "." + fileName.substringAfterLast('.') else ""
            pending = { out ->
                job.run {
                    try {
                        ctx.contentResolver.openInputStream(src)!!.use { s ->
                            ctx.contentResolver.openOutputStream(out)!!.use { d -> Crypto.encryptStream(s, d, secret, ext, job.hooks) }
                        }
                    } catch (e: Throwable) {
                        // لا نترك ملفاً مبتوراً في الوجهة عند الإلغاء أو الفشل
                        try { android.provider.DocumentsContract.deleteDocument(ctx.contentResolver, out) } catch (_: Exception) {}
                        throw e
                    }
                    "✓ " + ctx.getString(R.string.crypto_file_encrypted_saved)
                }
            }
            saver.launch(if (randomName) "${Crypto.randomFileStem()}.enc" else "$fileName.enc")
        }
    }

    fun decrypt() {
        val secret = try { sec.toDec(ring) } catch (e: Throwable) { job.fail(errMsg(e)); return } ?: return
        if (mode == 0) {
            val t = input
            if (t.isBlank()) { job.fail(ctx.getString(R.string.crypto_err_paste_cipher)); return }
            job.run { output = Crypto.decryptText(t, secret); "✓ " + ctx.getString(R.string.crypto_decrypted) }
        } else {
            val src = fileUri ?: run { job.fail(ctx.getString(R.string.err_choose_file)); return }
            if (fileInfo == null) { job.fail(ctx.getString(R.string.crypto_err_not_encrypted)); return }
            val stem = fileName.removeSuffix(".enc").substringBeforeLast('.')
            decTemp?.delete(); decTemp = null
            // نفكّ إلى ملف مؤقت أولاً: لا يُكتب شيء في الوجهة إلا بعد التحقق من كل القطع
            job.run {
                val tmp = ctx.newDecTemp()
                try {
                    val ext = ctx.contentResolver.openInputStream(src)!!.use { s ->
                        tmp.outputStream().use { d -> Crypto.decryptStream(s, d, secret, job.hooks) }
                    }
                    decName = stem + "_decrypted" + ext
                    decTemp = tmp
                } catch (e: Throwable) { tmp.delete(); throw e }
                "✓ " + ctx.getString(R.string.crypto_decrypted_verified)
            }
        }
    }

    Page {
        Intro(stringResource(R.string.crypto_intro_title), stringResource(R.string.crypto_intro_body))
        Section(stringResource(R.string.crypto_section_input), AppIcons.Lock) {
            Chips(listOf(stringResource(R.string.crypto_mode_text), stringResource(R.string.crypto_mode_file)), mode) { mode = it; job.clear() }
            if (mode == 0) {
                OutlinedTextField(
                    input, { input = it }, minLines = 4, maxLines = 8,
                    label = { Text(stringResource(R.string.crypto_input_label)) }, modifier = Modifier.fillMaxWidth()
                )
            } else {
                OutlineButton(
                    if (fileName.isEmpty()) stringResource(R.string.choose_file) else fileName,
                    { picker.launch(arrayOf("*/*")) }, Modifier.fillMaxWidth(), AppIcons.File
                )
                fileInfo?.let { Note(stringResource(R.string.crypto_file_encrypted_note, schemeLabel(it.scheme))) }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(randomName, { randomName = it }); Text(stringResource(R.string.crypto_random_name))
                }
            }
        }
        Section(stringResource(R.string.protection), AppIcons.Key) {
            SecretPicker(sec, ring, encrypting = true, hint = hint, dual = true, allowLegacy = true)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton(stringResource(R.string.action_encrypt), { encrypt() }, Modifier.weight(1f), AppIcons.Lock, enabled = !job.busy)
            TonalButton(stringResource(R.string.action_decrypt), { decrypt() }, Modifier.weight(1f), AppIcons.Key, enabled = !job.busy)
        }
        Status(job)
        if (job.busy && mode != 0) TonalButton(stringResource(R.string.cancel), { job.cancel() }, Modifier.fillMaxWidth())
        decTemp?.let { PrimaryButton(stringResource(R.string.crypto_save_file), { decSaver.launch(decName) }, Modifier.fillMaxWidth(), AppIcons.Export, enabled = !job.busy) }
        if (mode == 0 && output.isNotEmpty()) Section(stringResource(R.string.result), AppIcons.Shield) {
            ResultBox(output) { ctx.copySensitive(output, sensitive = Crypto.schemeOfText(output) == null) }
        }
    }
}
