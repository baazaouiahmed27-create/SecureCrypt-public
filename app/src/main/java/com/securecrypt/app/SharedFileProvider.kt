package com.securecrypt.app

import android.net.Uri
import androidx.core.content.FileProvider

/**
 * يعلن كل ملفات المشاركة كملف ثنائي عام. FileProvider الافتراضي يستنتج image/png من الامتداد،
 * فتعامل تطبيقات التواصل الملف كصورة وتضغطه (فيتلف المحتوى المخفي). هنا يُرسَل كمستند.
 */
class SharedFileProvider : FileProvider() {
    override fun getType(uri: Uri): String = "application/octet-stream"
}
