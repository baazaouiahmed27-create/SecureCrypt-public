package com.securecrypt.app

import android.content.Context
import android.content.res.Configuration
import java.util.Locale

/**
 * لغة التطبيق بمعزل عن لغة النظام (اختيارية من تبويب أدوات ▸ اللغة).
 * null = اتّباع لغة النظام تلقائياً. تُطبَّق عبر attachBaseContext في MainActivity
 * (الطريقة الموثوقة على كل إصدارات أندرويد 8+ دون أي مكتبة إضافية)، وتُزامَن مع
 * Err (كتالوج رسائل طبقة المنطق التي لا تصل إلى Context من أندرويد).
 */
object AppLanguage {
    data class Lang(val tag: String?, val nativeName: String)

    /** null = النظام؛ البقية رموز BCP-47 تطابق مجلدات values-xx. */
    val SUPPORTED = listOf(
        Lang(null, "—"),
        Lang("ar", "العربية"),
        Lang("en", "English"),
        Lang("fr", "Français"),
        Lang("es", "Español"),
        Lang("de", "Deutsch"),
        Lang("tr", "Türkçe"),
        Lang("ru", "Русский"),
        Lang("pt-BR", "Português (Brasil)"),
        Lang("id", "Bahasa Indonesia"),
        Lang("hi", "हिन्दी")
    )

    private const val PREF_KEY = "app_language"
    private fun prefs(c: Context) = c.applicationContext.getSharedPreferences("settings", Context.MODE_PRIVATE)

    fun get(c: Context): String? = prefs(c).getString(PREF_KEY, null)

    fun set(c: Context, tag: String?) {
        prefs(c).edit().apply { if (tag == null) remove(PREF_KEY) else putString(PREF_KEY, tag) }.apply()
    }

    /** يُستدعى من attachBaseContext. بلا اختيار محفوظ يُعاد base كما هو (لغة النظام). */
    fun wrap(base: Context): Context {
        val tag = get(base) ?: run { Err.setLanguage(null); return base }
        return applyLocale(base, tag)
    }

    private fun applyLocale(base: Context, tag: String): Context {
        val locale = Locale.forLanguageTag(tag)
        Locale.setDefault(locale)
        Err.setLanguage(tag)
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        config.setLayoutDirection(locale)
        return base.createConfigurationContext(config)
    }
}
