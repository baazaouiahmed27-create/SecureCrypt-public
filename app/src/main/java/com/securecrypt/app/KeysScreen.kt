package com.securecrypt.app

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import android.net.Uri

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun KeysScreen(ring: KeyRing) {
    val ctx = LocalContext.current
    val clip = LocalClipboardManager.current
    val job = rememberJob()
    var newKind by remember { mutableStateOf<KeyKind?>(null) }       // PAIR أو SYMMETRIC
    var showImport by remember { mutableStateOf(false) }
    var exportPriv by remember { mutableStateOf<KeyEntry?>(null) }
    var toDelete by remember { mutableStateOf<KeyEntry?>(null) }
    var pending by remember { mutableStateOf<((Uri) -> Unit)?>(null) }

    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { u ->
        if (u != null) pending?.invoke(u)
        pending = null
    }
    val binSaver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { u ->
        if (u != null) pending?.invoke(u)
        pending = null
    }
    var backupDialog by remember { mutableStateOf(false) }               // تصدير نسخة احتياطية
    var restoreUri by remember { mutableStateOf<Uri?>(null) }             // استعادة
    val restorePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u -> if (u != null) restoreUri = u }

    fun saveText(fileName: String, text: String) {
        pending = { out ->
            job.run {
                ctx.contentResolver.openOutputStream(out)!!.use { it.write(text.toByteArray(Charsets.UTF_8)) }
                "✓ " + ctx.getString(R.string.keys_file_saved)
            }
        }
        saver.launch(fileName)
    }

    fun guarded(block: () -> String) {
        try { job.status = "✓ " + block() } catch (e: Throwable) { job.fail(errMsg(e)) }
    }

    val keys = ring.list()

    Page {
        Intro(
            stringResource(R.string.keys_intro_title),
            stringResource(R.string.keys_intro_body)
        )
        Section(stringResource(R.string.keys_section_add), AppIcons.Plus) {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                PrimaryButton(stringResource(R.string.keykind_pair_ui), { newKind = KeyKind.PAIR }, Modifier.weight(1f), AppIcons.Key)
                TonalButton(stringResource(R.string.keykind_symmetric_ui), { newKind = KeyKind.SYMMETRIC }, Modifier.weight(1f), AppIcons.Lock)
            }
            OutlineButton(stringResource(R.string.keys_import_key), { showImport = true }, Modifier.fillMaxWidth(), AppIcons.Import)
        }
        Section(stringResource(R.string.keys_section_backup), AppIcons.Shield) {
            Note(stringResource(R.string.keys_backup_note))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                TonalButton(stringResource(R.string.keys_export_all), { ctx.requireAuth(ctx.getString(R.string.keys_auth_backup)) { backupDialog = true } }, Modifier.weight(1f), AppIcons.Export, enabled = keys.isNotEmpty())
                TonalButton(stringResource(R.string.keys_restore), { restorePicker.launch(arrayOf("*/*")) }, Modifier.weight(1f), AppIcons.Import)
            }
        }
        Status(job)

        if (keys.isEmpty()) {
            Note(stringResource(R.string.keys_empty))
        }
        keys.forEach { k ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                shape = MaterialTheme.shapes.large, modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(k.name, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                        Tag(
                            k.kind.label,
                            when (k.kind) {
                                KeyKind.PAIR -> MaterialTheme.colorScheme.primary
                                KeyKind.SYMMETRIC -> MaterialTheme.colorScheme.tertiary
                                KeyKind.CONTACT -> MaterialTheme.colorScheme.secondary
                            }
                        )
                    }
                    k.fingerprint?.let { Note(stringResource(R.string.keys_fingerprint, it)) }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        when (k.kind) {
                            KeyKind.PAIR, KeyKind.CONTACT -> {
                                SmallTextButton(stringResource(R.string.keys_copy_public), {
                                    ctx.copySensitive(KeyCodec.publicText(k.pub!!), sensitive = false); job.status = "✓ " + ctx.getString(R.string.keys_public_copied)
                                }, AppIcons.Copy)
                                SmallTextButton(stringResource(R.string.keys_save_public), {
                                    saveText("${k.name}.pub.txt", KeyCodec.fileText("public key: ${k.name}", KeyCodec.publicText(k.pub!!)))
                                }, AppIcons.Export)
                                if (k.kind == KeyKind.PAIR) SmallTextButton(Err.msg("keys_rotate"), {
                                    ctx.requireAuth(ctx.getString(R.string.keys_auth_export_private)) {
                                        guarded { ring.rotatePair(k.name); Err.msg("keys_rotated") }
                                    }
                                }, AppIcons.Key)
                                if (k.kind == KeyKind.PAIR) SmallTextButton(stringResource(R.string.keys_export_private), { ctx.requireAuth(ctx.getString(R.string.keys_auth_export_private)) { exportPriv = k } }, AppIcons.Shield)
                            }
                            KeyKind.SYMMETRIC -> {
                                SmallTextButton(stringResource(R.string.copy), {
                                    ctx.requireAuth(ctx.getString(R.string.keys_auth_copy_secret)) {
                                        guarded { ctx.copySensitive(KeyCodec.symText(k.secret())); ctx.getString(R.string.keys_secret_copied) }
                                    }
                                }, AppIcons.Copy)
                                SmallTextButton(stringResource(R.string.keys_save_as_file), {
                                    ctx.requireAuth(ctx.getString(R.string.keys_auth_save_secret)) {
                                        guarded {
                                            saveText("${k.name}.key.txt", KeyCodec.fileText("secret key: ${k.name}", KeyCodec.symText(k.secret())))
                                            ctx.getString(R.string.keys_choose_location)
                                        }
                                    }
                                }, AppIcons.Export)
                            }
                        }
                        SmallTextButton(stringResource(R.string.delete), { toDelete = k }, AppIcons.Trash, danger = true)
                    }
                }
            }
        }
        Note(
            stringResource(R.string.keys_footer_note),
        )
    }

    // ---- إنشاء ----
    newKind?.let { kind ->
        var name by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { newKind = null },
            title = { Text(stringResource(if (kind == KeyKind.PAIR) R.string.keys_new_pair else R.string.keys_new_secret)) },
            text = {
                OutlinedTextField(name, { name = it }, singleLine = true, label = { Text(stringResource(R.string.keys_name_label)) }, modifier = Modifier.fillMaxWidth())
            },
            confirmButton = {
                TextButton({
                    guarded {
                        if (kind == KeyKind.PAIR) ring.addPair(name, Crypto.newPrivateKey()) else ring.addSymmetric(name, Crypto.newSymKey())
                        ctx.getString(R.string.keys_created)
                    }
                    newKind = null
                }) { Text(stringResource(R.string.keys_create)) }
            },
            dismissButton = { TextButton({ newKind = null }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    // ---- استيراد ----
    if (showImport) {
        var name by remember { mutableStateOf("") }
        var text by remember { mutableStateOf("") }
        var kpw by remember { mutableStateOf("") }
        var err by remember { mutableStateOf("") }
        val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
            if (u != null) try {
                text = ctx.readText(u)
                if (name.isEmpty()) name = ctx.displayName(u).substringBeforeLast('.').removeSuffix(".pub").removeSuffix(".key")
            } catch (e: Throwable) { err = errMsg(e) }
        }
        AlertDialog(
            onDismissRequest = { showImport = false },
            title = { Text(stringResource(R.string.keys_import_key)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(name, { name = it }, singleLine = true, label = { Text(stringResource(R.string.keys_name_label)) }, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(text, { text = it; err = "" }, minLines = 2, maxLines = 4,
                        label = { Text(stringResource(R.string.keys_paste_key_here)) }, modifier = Modifier.fillMaxWidth())
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        SmallTextButton(stringResource(R.string.from_file), { filePicker.launch(arrayOf("*/*")) }, AppIcons.Import)
                        SmallTextButton(stringResource(R.string.from_clipboard), { text = clip.getText()?.text ?: ""; err = "" }, AppIcons.Copy)
                    }
                    if (text.trim().startsWith(KeyCodec.PRIVATE_LOCKED))
                        PwField(stringResource(R.string.private_key_password), kpw, { kpw = it }, false)
                    if (err.isNotEmpty()) Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = {
                TextButton({
                    try {
                        val p = KeyCodec.decode(text)
                        val label = name.ifEmpty { ctx.getString(R.string.keys_imported_default_name) }
                        when (p.type) {
                            KeyCodec.PUBLIC -> ring.addContact(label, p.bytes)
                            KeyCodec.SYMMETRIC -> ring.addSymmetric(label, p.bytes)
                            else -> {
                                val d = KeyCodec.toDecrypt(text, kpw) as DecSecret.PrivateKey
                                ring.addPair(label, d.priv)
                            }
                        }
                        job.status = "✓ " + ctx.getString(R.string.keys_imported)
                        showImport = false
                    } catch (e: Throwable) { err = errMsg(e) }
                }) { Text(stringResource(R.string.keys_import_btn)) }
            },
            dismissButton = { TextButton({ showImport = false }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    // ---- تصدير الخاص ----
    exportPriv?.let { k ->
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { exportPriv = null },
            title = { Text(stringResource(R.string.keys_export_private_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        stringResource(R.string.keys_export_private_warning),
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.tertiary
                    )
                    PwField(stringResource(R.string.keys_export_pw_label), pw, { pw = it }, false)
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        SmallTextButton(stringResource(R.string.copy), {
                            guarded {
                                ctx.copySensitive(KeyCodec.privateText(k.secret(), checkPw(pw))); ctx.getString(R.string.keys_private_copied)
                            }
                            exportPriv = null
                        }, AppIcons.Copy)
                        SmallTextButton(stringResource(R.string.keys_save_as_file), {
                            guarded {
                                saveText("${k.name}.private.txt", KeyCodec.fileText("PRIVATE key: ${k.name}", KeyCodec.privateText(k.secret(), checkPw(pw))))
                                ctx.getString(R.string.keys_choose_location)
                            }
                            exportPriv = null
                        }, AppIcons.Export)
                    }
                }
            },
            confirmButton = { TextButton({ exportPriv = null }) { Text(stringResource(R.string.close)) } }
        )
    }

    // ---- نسخة احتياطية ----
    if (backupDialog) {
        var pw by remember { mutableStateOf("") }
        var pw2 by remember { mutableStateOf("") }
        var err by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { backupDialog = false },
            title = { Text(stringResource(R.string.keys_auth_backup)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.keys_backup_warning),
                        style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.tertiary)
                    PwField(stringResource(R.string.keys_backup_pw), pw, { pw = it; err = "" }, false)
                    PwField(stringResource(R.string.confirm_password), pw2, { pw2 = it; err = "" }, false)
                    StrengthMeter(pw)
                    if (err.isNotEmpty()) Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            },
            confirmButton = {
                TextButton({
                    if (pw.length < Crypto.MIN_PASSWORD) err = Err.msg("secret_password_too_short", Crypto.MIN_PASSWORD)
                    else if (pw != pw2) err = Err.msg("secret_passwords_mismatch")
                    else {
                        val p = pw
                        backupDialog = false
                        pending = { out ->
                            job.run {
                                val blob = ring.exportBackup(p)
                                ctx.contentResolver.openOutputStream(out)!!.use { it.write(blob) }
                                "✓ " + ctx.getString(R.string.keys_backup_saved, ring.list().size)
                            }
                        }
                        binSaver.launch("securecrypt_keys_${stamp()}.sckr")
                    }
                }) { Text(stringResource(R.string.keys_export_btn)) }
            },
            dismissButton = { TextButton({ backupDialog = false }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    // ---- استعادة ----
    restoreUri?.let { u ->
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { restoreUri = null },
            title = { Text(stringResource(R.string.keys_restore_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.keys_restore_note), style = MaterialTheme.typography.bodyMedium)
                    PwField(stringResource(R.string.keys_backup_pw), pw, { pw = it }, false)
                }
            },
            confirmButton = {
                TextButton({
                    val p = pw
                    restoreUri = null
                    job.run {
                        val data = ctx.readBytes(u, 4 * 1024 * 1024)
                        val r = ring.importBackup(data, p)
                        "✓ " + ctx.getString(R.string.keys_restored, r.added) + if (r.skipped > 0) ctx.getString(R.string.keys_restored_skipped, r.skipped) else ""
                    }
                }) { Text(stringResource(R.string.keys_restore)) }
            },
            dismissButton = { TextButton({ restoreUri = null }) { Text(stringResource(R.string.cancel)) } }
        )
    }

    // ---- حذف ----
    toDelete?.let { k ->
        AlertDialog(
            onDismissRequest = { toDelete = null },
            title = { Text(stringResource(R.string.keys_delete_title, k.name)) },
            text = { Text(stringResource(R.string.keys_delete_body)) },
            confirmButton = { TextButton({ ring.remove(k.name); toDelete = null; job.status = "✓ " + ctx.getString(R.string.keys_deleted) }) { Text(stringResource(R.string.delete)) } },
            dismissButton = { TextButton({ toDelete = null }) { Text(stringResource(R.string.cancel)) } }
        )
    }
}

/** كلمة سر التصدير: فارغة = بلا حماية، وإلا يجب أن تبلغ الحد الأدنى. */
private fun checkPw(pw: String): String? {
    if (pw.isEmpty()) return null
    if (pw.length < Crypto.MIN_PASSWORD) throw AppError("key_export_password_too_short", Crypto.MIN_PASSWORD)
    return pw
}
