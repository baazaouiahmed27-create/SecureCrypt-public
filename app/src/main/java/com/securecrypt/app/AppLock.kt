package com.securecrypt.app

import android.content.Context
import android.content.ContextWrapper
import android.os.SystemClock
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * قفل التطبيق: بصمة/وجه أو قفل الجهاز (PIN/نمط/كلمة مرور).
 * يُطلب عند فتح التطبيق وبعد عودته من الخلفية بأكثر من 30 ثانية، وقبل تصدير أي مفتاح خاص أو سري.
 * إن لم يكن للجهاز قفل شاشة فلا يمكن التحقق من شيء، فلا يُطبَّق القفل (الجهاز نفسه بلا حماية).
 */
object AppLock {
    private const val GRACE_MS = 30_000L
    private const val AUTH = BIOMETRIC_WEAK or DEVICE_CREDENTIAL

    @Volatile private var unlocked = false
    @Volatile private var leftAt = 0L

    private fun prefs(c: Context) = c.applicationContext.getSharedPreferences("settings", Context.MODE_PRIVATE)
    fun enabled(c: Context): Boolean = prefs(c).getBoolean("app_lock", false)
    fun setEnabled(c: Context, v: Boolean) { prefs(c).edit().putBoolean("app_lock", v).apply() }

    fun available(c: Context): Boolean =
        BiometricManager.from(c).canAuthenticate(AUTH) == BiometricManager.BIOMETRIC_SUCCESS

    private fun now() = SystemClock.elapsedRealtime()

    /** هل يجب عرض شاشة القفل الآن (عند الإنشاء أو العودة للمقدمة)؟ */
    fun needsUnlock(c: Context): Boolean =
        enabled(c) && available(c) && !(unlocked && now() - leftAt <= GRACE_MS)

    fun markUnlocked() { unlocked = true; leftAt = now() }
    fun noteLeft() { leftAt = now() }

    fun prompt(a: FragmentActivity, title: String, subtitle: String? = null, onResult: (ok: Boolean, error: CharSequence?) -> Unit) {
        val cb = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onResult(true, null)
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onResult(false, errString)
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .apply { if (subtitle != null) setSubtitle(subtitle) }
            .setAllowedAuthenticators(AUTH)
            .setConfirmationRequired(false)
            .build()
        BiometricPrompt(a, ContextCompat.getMainExecutor(a), cb).authenticate(info)
    }
}

fun Context.findFragmentActivity(): FragmentActivity? {
    var c: Context = this
    while (c is ContextWrapper) { if (c is FragmentActivity) return c; c = c.baseContext }
    return null
}

/**
 * ينفّذ onOk بعد التحقق من صاحب الجهاز. يُستخدم قبل الإجراءات الحساسة (تصدير المفاتيح).
 * بلا قفل شاشة في الجهاز لا يوجد ما يُتحقَّق منه فيُنفَّذ مباشرة.
 */
fun Context.requireAuth(title: String, onOk: () -> Unit) {
    if (!AppLock.available(this)) { onOk(); return }
    val a = findFragmentActivity() ?: return
    AppLock.prompt(a, title) { ok, _ -> if (ok) onOk() }
}

@Composable
fun LockScreen(activity: FragmentActivity, onUnlocked: () -> Unit) {
    var msg by remember { mutableStateOf("") }
    val title = stringResource(R.string.applock_unlock_title)
    val subtitle = stringResource(R.string.applock_unlock_subtitle)
    fun ask() {
        AppLock.prompt(activity, title, subtitle) { ok, err ->
            if (ok) { AppLock.markUnlocked(); onUnlocked() } else msg = err?.toString() ?: ""
        }
    }
    LaunchedEffect(Unit) { ask() }
    Column(
        Modifier.fillMaxSize().padding(32.dp),
        verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Icon(AppIcons.Lock, null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Text(stringResource(R.string.applock_locked_label), style = MaterialTheme.typography.titleLarge)
        if (msg.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(msg, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center)
        }
        Spacer(Modifier.height(24.dp))
        PrimaryButton(stringResource(R.string.applock_unlock_button), { ask() }, icon = AppIcons.Lock)
    }
}
