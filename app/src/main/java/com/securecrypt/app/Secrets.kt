package com.securecrypt.app

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp

/** كيف تُحمى البيانات أو تُفتح. */
enum class Method(val key: String) {
    NONE("method_none"),
    PASSWORD("method_password"),
    SAVED("method_saved"),
    PASTED("method_pasted");

    val label: String get() = Err.msg(key)
}

fun schemeLabel(s: Scheme) = when (s) {
    Scheme.PASSWORD -> Err.msg("scheme_password")
    Scheme.SYMMETRIC -> Err.msg("scheme_symmetric")
    Scheme.PUBLIC_KEY -> Err.msg("scheme_public_key")
}

/**
 * حالة اختيار "ما الذي يحمي البيانات": لا تُحفظ في حزمة الحالة المحفوظة عمداً
 * (حتى لا تنتقل كلمات السر إلى ذاكرة النظام عند تدوير الشاشة).
 */
class SecretState(start: Method = Method.PASSWORD) {
    var method by mutableStateOf(start)
    var pw by mutableStateOf("")
    var pw2 by mutableStateOf("")
    var show by mutableStateOf(false)
    var legacy by mutableStateOf(false)   // ENC2 (scrypt) للتوافق مع نسخة الحاسوب
    var keyName by mutableStateOf("")
    var pasted by mutableStateOf("")
    var keyPw by mutableStateOf("")

    fun toEnc(ring: KeyRing, confirm: Boolean): EncSecret? = when (method) {
        Method.NONE -> null
        Method.PASSWORD -> {
            if (pw.length < Crypto.MIN_PASSWORD) throw AppError("secret_password_too_short", Crypto.MIN_PASSWORD)
            if (confirm && pw != pw2) throw AppError("secret_passwords_mismatch")
            EncSecret.Password(pw, legacy)
        }
        Method.SAVED -> {
            val e = ring.get(keyName) ?: throw AppError("secret_choose_saved_key")
            when (e.kind) {
                KeyKind.SYMMETRIC -> EncSecret.SymKey(e.secret())
                KeyKind.PAIR, KeyKind.CONTACT -> EncSecret.PublicKey(e.pub!!)
            }
        }
        Method.PASTED -> KeyCodec.toEncrypt(pasted)
    }

    fun toDec(ring: KeyRing): DecSecret? = when (method) {
        Method.NONE -> null
        Method.PASSWORD -> {
            if (pw.isEmpty()) throw AppError("secret_enter_password")
            DecSecret.Password(pw)
        }
        Method.SAVED -> {
            val e = ring.get(keyName) ?: throw AppError("secret_choose_saved_key")
            when (e.kind) {
                KeyKind.SYMMETRIC -> DecSecret.SymKey(e.secret())
                KeyKind.PAIR -> DecSecret.PrivateKey(e.secret())
                KeyKind.CONTACT -> throw AppError("secret_contact_cannot_decrypt")
            }
        }
        Method.PASTED -> KeyCodec.toDecrypt(pasted, keyPw)
    }

    /** يختار الطريقة المناسبة تلقائياً بحسب ما اكتُشف في الترويسة. */
    fun applyHint(s: Scheme, ring: KeyRing) {
        val keys = ring.list()
        when (s) {
            Scheme.PASSWORD -> method = Method.PASSWORD
            Scheme.SYMMETRIC -> keys.firstOrNull { it.kind == KeyKind.SYMMETRIC }
                ?.let { method = Method.SAVED; keyName = it.name } ?: run { method = Method.PASTED }
            Scheme.PUBLIC_KEY -> keys.firstOrNull { it.kind == KeyKind.PAIR }
                ?.let { method = Method.SAVED; keyName = it.name } ?: run { method = Method.PASTED }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SecretPicker(
    sec: SecretState, ring: KeyRing, encrypting: Boolean,
    allowNone: Boolean = false, confirm: Boolean = encrypting, hint: Scheme? = null,
    dual: Boolean = false,  // الشاشة تستخدم المنتقي للتشفير وفك التشفير معاً
    allowLegacy: Boolean = false
) {
    val ctx = LocalContext.current
    val clip = LocalClipboardManager.current
    val methods = if (allowNone) Method.entries.toList() else Method.entries.filter { it != Method.NONE }
    val keyFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { u ->
        if (u != null) try { sec.pasted = ctx.readText(u) } catch (e: Throwable) {
            Toast.makeText(ctx, errMsg(e), Toast.LENGTH_LONG).show()
        }
    }

    Chips(methods.map { it.label }, methods.indexOf(sec.method).coerceAtLeast(0)) { sec.method = methods[it] }
    if (hint != null) Note(stringResource(R.string.secret_detected, schemeLabel(hint)))

    when (sec.method) {
        Method.NONE -> Note(stringResource(R.string.secret_none_warning), warn = true)

        Method.PASSWORD -> {
            PwField(stringResource(R.string.password), sec.pw, { sec.pw = it }, sec.show)
            if (encrypting) StrengthMeter(sec.pw)
            if (confirm) PwField(if (dual) stringResource(R.string.secret_confirm_encrypt_only) else stringResource(R.string.confirm_password), sec.pw2, { sec.pw2 = it }, sec.show)
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically) {
                Checkbox(sec.show, { sec.show = it }); Text(stringResource(R.string.show))
                androidx.compose.foundation.layout.Spacer(Modifier.weight(1f))
                if (encrypting) SmallTextButton(stringResource(R.string.tools_generate), {
                    sec.pw = Crypto.generatePassword(); sec.pw2 = sec.pw; sec.show = true
                })
                SmallTextButton(stringResource(R.string.copy), { ctx.copySensitive(sec.pw) }, AppIcons.Copy)
            }
            if (encrypting) Note(stringResource(R.string.secret_min_chars, Crypto.MIN_PASSWORD))
            if (encrypting && allowLegacy) {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(sec.legacy, { sec.legacy = it }); Text(stringResource(R.string.secret_legacy_compat))
                }
                if (sec.legacy) Note(stringResource(R.string.secret_legacy_warning), warn = true)
            }
        }

        Method.SAVED -> {
            val keys = ring.list().filter { encrypting || it.kind != KeyKind.CONTACT }
            if (keys.isEmpty()) {
                Note(stringResource(R.string.secret_no_saved_keys))
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    keys.forEach { k ->
                        FilterChip(sec.keyName == k.name, { sec.keyName = k.name }, label = { Text("${k.name} · ${k.kind.label}") })
                    }
                }
                val sel = keys.firstOrNull { it.name == sec.keyName }
                if (encrypting && sel != null) Note(
                    when (sel.kind) {
                        KeyKind.PAIR -> stringResource(R.string.secret_will_pair)
                        KeyKind.CONTACT -> stringResource(R.string.secret_will_contact)
                        KeyKind.SYMMETRIC -> stringResource(R.string.secret_will_symmetric)
                    }
                )
            }
        }

        Method.PASTED -> {
            OutlinedTextField(
                sec.pasted, { sec.pasted = it }, minLines = 2, maxLines = 5, modifier = Modifier.fillMaxWidth(),
                label = {
                    Text(
                        if (dual) stringResource(R.string.secret_paste_dual)
                        else if (encrypting) stringResource(R.string.secret_paste_enc)
                        else stringResource(R.string.secret_paste_dec)
                    )
                }
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SmallTextButton(stringResource(R.string.from_file), { keyFile.launch(arrayOf("*/*")) }, AppIcons.Import)
                SmallTextButton(stringResource(R.string.secret_paste_clipboard), {
                    sec.pasted = clip.getText()?.text ?: ""
                }, AppIcons.Copy)
            }
            if ((!encrypting || dual) && sec.pasted.trim().startsWith(KeyCodec.PRIVATE_LOCKED)) {
                PwField(stringResource(R.string.private_key_password), sec.keyPw, { sec.keyPw = it }, false)
            }
        }
    }
}
