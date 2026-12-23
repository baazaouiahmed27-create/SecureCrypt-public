package com.securecrypt.app

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * يلفّ الأسرار بمفتاح AES لا يخرج من مخزن مفاتيح أندرويد (العتاد الآمن إن وُجد).
 *  v1: المفتاح القديم (يبقى لقراءة المحفوظات القديمة ثم يُرحَّل ويُحذف).
 *  v2: يضيف setUnlockedDeviceRequired (أندرويد 9+): لا يعمل المفتاح والجهاز مقفل.
 */
object Vault {
    private const val ALIAS_V1 = "securecrypt_keyring_v1"
    private const val ALIAS_V2 = "securecrypt_keyring_v2"
    private const val IV_LEN = 12
    const val CURRENT = 2

    private fun spec(alias: String, strongBox: Boolean, unlocked: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (strongBox && Build.VERSION.SDK_INT >= 28) b.setIsStrongBoxBacked(true)
        if (unlocked && Build.VERSION.SDK_INT >= 28) b.setUnlockedDeviceRequired(true)
        return b.build()
    }

    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(version: Int): SecretKey {
        val alias = if (version == 1) ALIAS_V1 else ALIAS_V2
        (store().getKey(alias, null) as? SecretKey)?.let { return it }
        if (version == 1) throw AppError("vault_legacy_key_missing")
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        // نفضّل StrongBox + اشتراط فتح الجهاز، وننزل تدريجياً إن لم يدعمه الجهاز
        val attempts = listOf(true to true, false to true, true to false, false to false)
        var last: Exception? = null
        for ((sb, unl) in attempts) {
            try { kg.init(spec(alias, sb, unl)); return kg.generateKey() } catch (e: Exception) { last = e }
        }
        throw last ?: AppError("vault_create_failed")
    }

    fun wrap(data: ByteArray): ByteArray = try {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key(CURRENT))
        c.iv + c.doFinal(data)
    } catch (e: Exception) {
        throw AppError("vault_access_failed")
    }

    fun unwrap(blob: ByteArray, version: Int = CURRENT): ByteArray = try {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(version), GCMParameterSpec(128, blob.copyOf(IV_LEN)))
        c.doFinal(blob, IV_LEN, blob.size - IV_LEN)
    } catch (e: Exception) {
        throw AppError("vault_unwrap_failed")
    }

    fun deleteLegacy() { try { store().deleteEntry(ALIAS_V1) } catch (_: Exception) {} }
}

enum class KeyKind(val key: String) {
    PAIR("keykind_pair"),
    SYMMETRIC("keykind_symmetric"),
    CONTACT("keykind_contact");

    val label: String get() = Err.msg(key)
}

class KeyEntry(val name: String, val kind: KeyKind, val pub: ByteArray?, private val wrapped: ByteArray?, val ver: Int = Vault.CURRENT) {
    /** المفتاح الخاص (للزوج) أو المفتاح السري (للمتماثل). */
    fun secret(): ByteArray = Vault.unwrap(wrapped ?: throw AppError("keyentry_no_secret"), ver)
    val fingerprint: String? get() = pub?.let(KeyCodec::fingerprint)
}

/**
 * حلقة المفاتيح: أسماء ← مفاتيح، محفوظة في تخزين التطبيق الخاص.
 * الأسرار (الخاص/المتماثل) مغلّفة بمخزن أندرويد، والعامة مخزّنة كما هي.
 */
class KeyRing(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("keyring", Context.MODE_PRIVATE)
    private var rev by mutableIntStateOf(0)
    private val storage = object : com.securecrypt.core.KeyStorage {
        override fun read(name: String): String? = prefs.getString(name, null)
        override fun commit(puts: Map<String, String>, removes: Set<String>): Boolean {
            val ed = prefs.edit()
            puts.forEach { (k, v) -> ed.putString(k, v) }
            removes.forEach { ed.remove(it) }
            return ed.commit()
        }
    }

    init { migrateLegacy() }

    /** يعيد تغليف المفاتيح المحفوظة بالمفتاح القديم (v1) بمفتاح v2 ثم يحذف القديم. */
    private fun migrateLegacy() {
        try {
            var remaining = false
            for ((n, v) in prefs.all) {
                val e = (v as? String)?.let { parse(n, it) } ?: continue
                if (e.ver >= Vault.CURRENT) continue
                if (e.kind == KeyKind.CONTACT) {   // لا سر فيها
                    prefs.edit().putString(n, "${e.kind.name}|${b64(e.pub)}||${Vault.CURRENT}").commit(); continue
                }
                try {
                    val raw = Vault.unwrap(wrapBlob(e), 1)
                    prefs.edit().putString(n, "${e.kind.name}|${b64(e.pub)}|${b64(Vault.wrap(raw))}|${Vault.CURRENT}").commit()
                } catch (_: Exception) { remaining = true }
            }
            if (!remaining) Vault.deleteLegacy()
        } catch (_: Exception) { }
    }

    private fun wrapBlob(e: KeyEntry): ByteArray = unb64(prefs.getString(e.name, "")!!.split("|")[2]) ?: ByteArray(0)

    private fun b64(b: ByteArray?) = if (b == null) "" else Base64.getEncoder().encodeToString(b)
    private fun unb64(s: String): ByteArray? = if (s.isEmpty()) null else Base64.getDecoder().decode(s)

    private fun parse(name: String, v: String): KeyEntry? {
        return try {
            // SharedPreferences may contain stale or damaged values (e.g. interrupted restore).
            // A single malformed record must not make the entire key list inaccessible.
            val p = v.split("|")
            if (p.size != 3 && p.size != 4) return null
            val kind = KeyKind.valueOf(p[0])
            val ver = if (p.size == 4) (p[3].toIntOrNull() ?: return null) else 1
            if (ver !in 1..Vault.CURRENT) return null
            val pub = unb64(p[1])
            val wrapped = unb64(p[2])
            when (kind) {
                KeyKind.PAIR -> if (pub?.size != Crypto.KEY_LEN || wrapped == null || wrapped.size != 60) return null
                KeyKind.CONTACT -> if (pub?.size != Crypto.KEY_LEN || wrapped != null) return null
                KeyKind.SYMMETRIC -> if (pub != null || wrapped == null || wrapped.size != 60) return null
            }
            KeyEntry(name, kind, pub, wrapped, ver)
        } catch (_: Exception) {
            null
        }
    }

    fun list(): List<KeyEntry> {
        rev // اشتراك في الحالة كي تُحدَّث الواجهة عند التغيير
        return prefs.all.mapNotNull { (n, v) -> (v as? String)?.let { parse(n, it) } }
            .sortedBy { it.name.lowercase() }
    }

    fun get(name: String): KeyEntry? = prefs.getString(name, null)?.let { parse(name, it) }

    private fun uniqueName(base: String): String {
        val b = base.trim().ifEmpty { Err.msg("default_key_name") }.take(40)
        if (prefs.getString(b, null) == null) return b
        var i = 2
        while (prefs.getString("$b ($i)", null) != null) i++
        return "$b ($i)"
    }

    private fun put(name: String, kind: KeyKind, pub: ByteArray?, wrapped: ByteArray?): String {
        val n = uniqueName(name)
        prefs.edit().putString(n, "${kind.name}|${b64(pub)}|${b64(wrapped)}|${Vault.CURRENT}").apply()
        rev++
        return n
    }

    fun addPair(name: String, priv: ByteArray): String =
        put(name, KeyKind.PAIR, Crypto.publicOf(priv), Vault.wrap(priv))

    fun addSymmetric(name: String, key: ByteArray): String = put(name, KeyKind.SYMMETRIC, null, Vault.wrap(key))

    fun addContact(name: String, pub: ByteArray): String = put(name, KeyKind.CONTACT, pub, null)

    /** نسخة احتياطية مشفّرة بكلمة سر لكل المفاتيح (تتطلب فتح الأسرار من المخزن الآمن). */
    fun exportBackup(password: String): ByteArray =
        KeyBackup.pack(list().map { KeyBackup.Item(it.name, it.kind.name, it.pub, if (it.kind == KeyKind.CONTACT) null else it.secret()) }, password)

    class ImportResult(val added: Int, val skipped: Int)

    /** يستعيد مفاتيح من نسخة احتياطية؛ المفتاح الموجود أصلاً (نفس البصمة/السر) يُتخطّى. */
    fun importBackup(data: ByteArray, password: String): ImportResult {
        val items = KeyBackup.unpack(data, password)
        val existing = list()
        val pubs = existing.mapNotNull { it.pub }.map { KeyCodec.fingerprint(it) }.toMutableSet()
        val syms = existing.filter { it.kind == KeyKind.SYMMETRIC }.map { java.util.Base64.getEncoder().encodeToString(it.secret()) }.toMutableSet()
        var added = 0; var skipped = 0
        for (i in items) {
            when (KeyKind.valueOf(i.kind)) {
                KeyKind.PAIR -> {
                    val fp = KeyCodec.fingerprint(Crypto.publicOf(i.secret!!))
                    if (fp in pubs) skipped++ else { addPair(i.name, i.secret); pubs += fp; added++ }
                }
                KeyKind.CONTACT -> {
                    val fp = KeyCodec.fingerprint(i.pub!!)
                    if (fp in pubs) skipped++ else { addContact(i.name, i.pub); pubs += fp; added++ }
                }
                KeyKind.SYMMETRIC -> {
                    val k = java.util.Base64.getEncoder().encodeToString(i.secret!!)
                    if (k in syms) skipped++ else { addSymmetric(i.name, i.secret); syms += k; added++ }
                }
            }
        }
        return ImportResult(added, skipped)
    }

    /**
     * تدوير زوج مفاتيح: يُنقل القديم إلى "الاسم (old)" ليبقى فك الملفات القديمة ممكناً،
     * ويُنشأ زوج جديد بالاسم الأصلي. على المستخدم إرسال المفتاح العام الجديد لمراسليه.
     */
    fun rotatePair(name: String): String {
        val e = get(name) ?: throw AppError("keyentry_no_secret")
        if (e.kind != KeyKind.PAIR) throw AppError("keys_rotate_only_pair")
        // نجهّز الزوج الجديد كاملاً قبل أي كتابة: إن فشل التوليد أو التغليف لا يتغيّر شيء.
        val priv = Crypto.newPrivateKey()
        val newRecord = try {
            "${KeyKind.PAIR.name}|${b64(Crypto.publicOf(priv))}|${b64(Vault.wrap(priv))}|${Vault.CURRENT}"
        } finally { priv.fill(0) }
        try { com.securecrypt.core.KeyRotation.rotate(storage, name, newRecord) }
        catch (x: com.securecrypt.core.KeyRotationException) { rev++; throw AppError(x.code) }
        rev++
        return name
    }

    fun remove(name: String) {
        prefs.edit().remove(name).apply()
        rev++
    }
}
