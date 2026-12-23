package com.securecrypt.app

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.provider.OpenableColumns
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.FileNotFoundException
import java.security.GeneralSecurityException

fun errMsg(e: Throwable): String = when (e) {
    is AppError -> e.message ?: Err.msg("err_generic")
    is GeneralSecurityException -> Err.msg("err_bad_secret_or_corrupt")
    is IllegalStateException -> e.message ?: Err.msg("err_generic")
    is IllegalArgumentException -> Err.msg("err_invalid_input")
    is OutOfMemoryError -> Err.msg("err_out_of_memory")
    is FileNotFoundException -> Err.msg("err_file_not_found")
    else -> e.message ?: Err.msg("err_unknown")
}

fun Context.displayName(u: Uri): String =
    contentResolver.query(u, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    } ?: "file"

/** حجم الملف بالبايت إن أمكن معرفته، وإلا -1. */
fun Context.fileSize(u: Uri): Long =
    contentResolver.query(u, arrayOf(OpenableColumns.SIZE), null, null, null)?.use {
        if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else -1L
    } ?: -1L

fun Context.loadBitmap(u: Uri): Bitmap =
    (contentResolver.openInputStream(u)!!.use { BitmapFactory.decodeStream(it) })
        ?: throw AppError("err_image_read_failed")

/** يقرأ الملف كاملاً في الذاكرة مع حدّ أقصى لحجمه. */
fun Context.readBytes(u: Uri, max: Int): ByteArray {
    val out = ByteArrayOutputStream()
    val buf = ByteArray(64 * 1024)
    contentResolver.openInputStream(u)!!.use { s ->
        while (true) {
            val r = s.read(buf)
            if (r < 0) break
            out.write(buf, 0, r)
            if (out.size() > max) throw AppError("err_file_too_big", humanSize(max.toLong()))
        }
    }
    return out.toByteArray()
}

fun Context.readText(u: Uri, max: Int = 64 * 1024): String = String(readBytes(u, max), Charsets.UTF_8)

fun humanSize(n: Long): String = when {
    n < 1024 -> Err.msg("unit_byte", n)
    n < 1024 * 1024 -> Err.msg("unit_kb", n / 1024.0)
    else -> Err.msg("unit_mb", n / 1024.0 / 1024.0)
}

/** مهمة خلفية بحالة نصية: تبدأ النتيجة بـ ✓ للنجاح و ✗ للخطأ. */
class Job(private val scope: CoroutineScope) {
    @Volatile private var stop = false
    /** يُمرَّر إلى Crypto: يوقف المعالجة عند أقرب قطعة بعد طلب الإلغاء. */
    val hooks = com.securecrypt.core.Hooks(isCancelled = { stop })
    fun cancel() { stop = true }
    var busy by mutableStateOf(false)
    var status by mutableStateOf("")
    val isError get() = status.startsWith("✗")

    fun fail(msg: String) { status = "✗ $msg" }
    fun clear() { status = "" }

    fun run(block: () -> String) {
        stop = false
        busy = true
        status = "⏳ " + Err.msg("job_processing")
        scope.launch {
            status = withContext(Dispatchers.IO) { try { block() } catch (e: Throwable) { "✗ " + errMsg(e) } }
            busy = false
        }
    }
}

@Composable
fun rememberJob(): Job {
    val s = rememberCoroutineScope()
    return remember { Job(s) }
}
