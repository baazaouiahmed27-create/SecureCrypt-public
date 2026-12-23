import com.securecrypt.app.*
import java.io.*

fun hx(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
fun un(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
const val PW = "كلمة سرّ ﻻ e\u0301 ① Ｐass"

fun main(a: Array<String>) {
    if (a[0] == "make") File(a[1]).printWriter().use { w ->
        val sym = ByteArray(32) { it.toByte() }
        val priv = ByteArray(32) { (it + 7).toByte() }
        val pub = Crypto.publicOf(priv)
        val big = ByteArray((1 shl 20) + 12345) { (it * 31).toByte() }
        fun line(n: String, t: String, s: String, blob: ByteArray, plain: ByteArray) = w.println(listOf(n, t, s, hx(blob), hx(plain)).joinToString("|"))
        for ((n, p) in listOf("small" to "مرحبا".toByteArray(), "big" to big)) {
            fun legacy(e: EncSecret) = ByteArrayOutputStream().also { Crypto.encryptStream(ByteArrayInputStream(p), it, e) }.toByteArray()
            line("$n-enc2", "pw", hx(PW.toByteArray()), legacy(EncSecret.Password(PW, legacy = true)), p)
            line("$n-enc4pw", "pw", hx(PW.toByteArray()), Crypto.encryptBytes(p, EncSecret.Password(PW)), p)
            line("$n-enc4sym", "sym", hx(sym), Crypto.encryptBytes(p, EncSecret.SymKey(sym)), p)
            line("$n-enc4pub", "priv", hx(priv), Crypto.encryptBytes(p, EncSecret.PublicKey(pub)), p)
            line("$n-scf5pw", "pw", hx(PW.toByteArray()), Crypto.encryptBytesScf5(p, EncSecret.Password(PW)), p)
        }
        w.println("codec|" + KeyCodec.privateText(priv, PW) + "|" + hx(priv))
        val items = listOf(KeyBackup.Item("أنا", "PAIR", pub, priv), KeyBackup.Item("s", "SYMMETRIC", null, sym))
        w.println("backup|" + hx(KeyBackup.pack(items, PW)))
    } else {
        var n = 0
        File(a[1]).forEachLine { l ->
            val f = l.split("|")
            when (f[0]) {
                "codec" -> check((KeyCodec.toDecrypt(f[1], PW) as DecSecret.PrivateKey).priv.contentEquals(un(f[2])))
                "backup" -> check(KeyBackup.unpack(un(f[1]), PW).map { it.name } == listOf("أنا", "s"))
                else -> {
                    val s = un(f[2])
                    val d = when (f[1]) { "pw" -> DecSecret.Password(String(s)); "sym" -> DecSecret.SymKey(s); else -> DecSecret.PrivateKey(s) }
                    check(Crypto.decryptBytes(un(f[3]), d).contentEquals(un(f[4]))) { f[0] }
                }
            }
            n++
        }
        println("Kotlin verified $n Swift cases")
    }
}
