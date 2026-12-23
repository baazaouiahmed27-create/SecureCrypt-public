package com.securecrypt.app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.MediaStore
import android.webkit.MimeTypeMap
import androidx.core.content.FileProvider
import java.io.File
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** إعدادات الخصوصية البسيطة. */
object Privacy {
    private fun prefs(c: Context) = c.applicationContext.getSharedPreferences("settings", Context.MODE_PRIVATE)
    fun blockScreenshots(c: Context): Boolean = prefs(c).getBoolean("block_shots", true)
    fun setBlockScreenshots(c: Context, v: Boolean) { prefs(c).edit().putBoolean("block_shots", v).apply() }
}

private const val CLIP_CLEAR_MS = 30_000L
private val uiHandler = Handler(Looper.getMainLooper())
private var pendingClear: Runnable? = null

/**
 * ينسخ نصاً إلى الحافظة. إن كان حساساً: يُعلَّم كحساس (أندرويد 13+ فلا يظهر في المعاينة)
 * ويُمسح تلقائياً بعد 30 ثانية ما دامت العملية حيّة ولم ينسخ المستخدم شيئاً آخر.
 */
fun Context.copySensitive(text: String, sensitive: Boolean = true) {
    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText("SecureCrypt", text)
    if (sensitive && Build.VERSION.SDK_INT >= 33) {
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
    }
    cm.setPrimaryClip(clip)
    pendingClear?.let(uiHandler::removeCallbacks)
    pendingClear = null
    if (!sensitive) return
    val r = Runnable {
        try {
            // من الخلفية (أندرويد 10+) لا يمكن قراءة الحافظة فتكون null؛ نمسح حينها أيضاً
            val cur = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
            if (cur == null || cur == text) {
                if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip()
                else cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        } catch (_: Throwable) { }
    }
    pendingClear = r
    uiHandler.postDelayed(r, CLIP_CLEAR_MS)
}

fun stamp(): String = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())

fun mimeFor(name: String): String =
    MimeTypeMap.getSingleton().getMimeTypeFromExtension(name.substringAfterLast('.', "").lowercase())
        ?: "application/octet-stream"

/** يحفظ في مجلد «التنزيلات» (أندرويد 10+ دون أي إذن). على الإصدارات الأقدم استخدم منتقي الملفات. */
fun Context.saveToDownloads(name: String, mime: String, write: (OutputStream) -> Unit): String {
    if (Build.VERSION.SDK_INT < 29) throw AppError("downloads_needs_android10")
    val clean = Payload.safeName(name)
    val values = ContentValues().apply {
        put(MediaStore.Downloads.DISPLAY_NAME, clean)
        put(MediaStore.Downloads.MIME_TYPE, mime)
        put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
        put(MediaStore.Downloads.IS_PENDING, 1)
    }
    val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
        ?: throw AppError("downloads_create_failed")
    try {
        contentResolver.openOutputStream(uri)!!.use(write)
        contentResolver.update(uri, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null)
    } catch (e: Throwable) {
        contentResolver.delete(uri, null, null)
        throw e
    }
    return clean
}

private const val SHARE_DIR = "shared"

/** يحذف الملفات المؤقتة التي أُنشئت للمشاركة (قد تحوي بيانات مستخرجة). */
fun Context.clearShareCache() {
    File(cacheDir, SHARE_DIR).listFiles()?.forEach { it.delete() }
    File(cacheDir, DEC_DIR).listFiles()?.forEach { it.delete() }
}

private const val DEC_DIR = "dec"

/** ملف مؤقت لنتيجة فك التشفير؛ لا يُنسخ إلى وجهته إلا بعد نجاح التحقق من كل القطع. */
fun Context.newDecTemp(): File = File(cacheDir, DEC_DIR).apply { mkdirs() }.let { File.createTempFile("dec", ".tmp", it) }

private var pendingShareClear: Runnable? = null
private const val SHARE_KEEP_MS = 30 * 60 * 1000L

/**
 * يشارك ملفاً عبر نافذة المشاركة. الملف المؤقت يُحذف عند فتح التطبيق وبعد 30 دقيقة.
 * إصلاحات: (1) مؤقّت الحذف السابق يُلغى فلا يحذف ملف المشاركة الجديدة قبل أوانها،
 * (2) ClipData صريحة مع صلاحية القراءة كي تقرأ التطبيقات الهدف الملف (واتساب، تيليغرام، جيميل…)،
 * (3) الإطلاق على الخيط الرئيسي، (4) خطأ واضح إن لم يوجد تطبيق مناسب.
 */
fun Context.shareFile(name: String, mime: String, write: (OutputStream) -> Unit) {
    val app = applicationContext
    pendingShareClear?.let(uiHandler::removeCallbacks)
    pendingShareClear = null
    val dir = File(cacheDir, SHARE_DIR).apply { mkdirs() }
    clearShareCache()
    val f = File(dir, Payload.safeName(name))
    f.outputStream().use(write)
    val uri = FileProvider.getUriForFile(this, "$packageName.files", f)
    val send = Intent(Intent.ACTION_SEND).apply {
        type = mime
        putExtra(Intent.EXTRA_STREAM, uri)
        clipData = ClipData(f.name, arrayOf("application/octet-stream"), ClipData.Item(uri))
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    val chooser = Intent.createChooser(send, null).apply {
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        if (this@shareFile !is android.app.Activity) addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    var failure: Throwable? = null
    val latch = java.util.concurrent.CountDownLatch(1)
    uiHandler.post {
        try { startActivity(chooser) } catch (e: Throwable) { failure = e } finally { latch.countDown() }
    }
    latch.await(5, java.util.concurrent.TimeUnit.SECONDS)
    failure?.let { f.delete(); throw AppError("share_failed") }
    val r = Runnable { app.clearShareCache(); pendingShareClear = null }
    pendingShareClear = r
    uiHandler.postDelayed(r, SHARE_KEEP_MS)
}
