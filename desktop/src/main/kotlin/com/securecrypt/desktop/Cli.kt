package com.securecrypt.desktop

import com.securecrypt.core.*
import java.io.File
import java.io.FileInputStream
import kotlin.system.exitProcess

object Cli {
    private const val USAGE = """SecureCrypt desktop (SCF5)
  scf5 keygen <name>                      -> <name>.key (private, keep secret) + <name>.pub
  scf5 symkey <file>                      -> random 32-byte symmetric key file
  scf5 signkey <name>                     -> <name>.sign (signing seed) + <name>.signpub
  scf5 encrypt -i IN -o OUT [--pub A.pub]... [--password] [--symkey F] [--sign NAME.sign] [--chunk 20]
  scf5 decrypt -i IN -d OUTDIR -n NAME [--key NAME.key | --password | --symkey F] [--trust X.signpub]... [--require-signature]
  scf5 inspect FILE
Key files use the same text format as the Android app (scpub1/scprv1/sckey1), so keys exported there work here.
Decrypt also opens legacy ENC2/3/4 files from the Android app (decrypt only).
Password: read from the SCF5_PASSWORD env var or prompted. Add --kdf pbkdf2 only for testing.
Run without arguments to open the graphical window."""

    private fun password(): String =
        System.getenv("SCF5_PASSWORD") ?: System.console()?.readPassword("Password: ")?.let { String(it) }
            ?: error("no password available (set SCF5_PASSWORD)")

    fun run(a: List<String>): Int {
        if (a.isEmpty()) { println(USAGE); return 1 }
        val opts = HashMap<String, MutableList<String>>(); val pos = ArrayList<String>(); var i = 1
        while (i < a.size) {
            if (a[i].startsWith("--") || a[i] in setOf("-i", "-o", "-d", "-n")) {
                val k = a[i]; val flag = k in setOf("--password", "--require-signature")
                opts.getOrPut(k) { ArrayList() }.add(if (flag) "" else a.getOrNull(++i) ?: error("missing value for $k"))
            } else pos.add(a[i])
            i++
        }
        fun one(k: String) = opts[k]?.firstOrNull()
        val scf = Engine.scf5(one("--kdf") ?: "argon2")
        try {
            when (a[0]) {
                "keygen" -> { val n = pos.first(); val k = scf.newPrivateKey()
                    Engine.writeKey(File("$n.key"), k, Engine.PRIVATE, "private key: $n"); Engine.writeKey(File("$n.pub"), scf.publicOf(k), Engine.PUBLIC, "public key: $n")
                    println("wrote $n.key (SECRET) and $n.pub, fingerprint ${Engine.fingerprint(scf.publicOf(k))}") }
                "symkey" -> { Engine.writeKey(File(pos.first()), scf.newSymmetricKey(), Engine.SYMMETRIC, "secret key"); println("wrote ${pos.first()} (SECRET)") }
                "signkey" -> { val n = pos.first(); val s = scf.newSigningSeed(); val p = scf.signingPublic(s)
                    Engine.writeKey(File("$n.sign"), s); Engine.writeKey(File("$n.signpub"), p)
                    println("wrote $n.sign (SECRET) and $n.signpub, fingerprint ${Engine.fingerprint(p)}") }
                "inspect" -> { val f0 = File(pos.first())
                    if (!Engine.isScf5(f0)) { println(FileInputStream(f0).use { Legacy.describe(it) }); return 0 }
                    val i2 = scf.inspect(FileInputStream(f0))
                    println("SCF5 v${i2.version}, chunk 2^${i2.chunkLog2}, signed=${i2.signed}, recipients: x25519=${i2.x25519Recipients} password=${i2.passwordRecipients} symmetric=${i2.symmetricRecipients}") }
                "encrypt" -> {
                    val rec = ArrayList<Scf5Recipient>()
                    opts["--pub"]?.forEach { rec.add(Scf5Recipient.X25519(Engine.readKey(File(it)))) }
                    opts["--symkey"]?.forEach { rec.add(Scf5Recipient.Symmetric(Engine.readKey(File(it)))) }
                    if (opts.containsKey("--password")) { val p = password(); if (p.length < 10) error("password must be at least 10 characters"); rec.add(Scf5Recipient.Password(p)) }
                    val inF = File(one("-i")!!); val ext = inF.extension.take(16).takeIf { Regex("[A-Za-z0-9]*").matches(it) } ?: ""
                    Scf5Files.encryptFile(scf, inF, File(one("-o")!!), rec,
                        Scf5Options(one("--chunk")?.toInt() ?: 20, ext, one("--sign")?.let { Engine.readKey(File(it)) }),
                        Hooks(onProgress = { System.err.print("\r${it shr 20} MiB") }))
                    System.err.println(); println("encrypted -> ${one("-o")}")
                }
                "decrypt" -> {
                    val sec: DSecret = when {
                        one("--key") != null -> DSecret.Priv(Engine.readKey(File(one("--key")!!)))
                        one("--symkey") != null -> DSecret.Sym(Engine.readKey(File(one("--symkey")!!)))
                        else -> DSecret.Password(password())
                    }
                    val trust = opts["--trust"]?.map { Engine.readKey(File(it)) }
                    val o = Engine.decryptAny(scf, File(one("-i")!!), File(one("-d") ?: "."), one("-n") ?: "decrypted", sec,
                        DecryptPolicy(opts.containsKey("--require-signature"), trust), Hooks(onProgress = { System.err.print("\r${it shr 20} MiB") }))
                    System.err.println(); println("decrypted -> ${o.file.path}" + (o.senderPublicKey?.let { "  (signed by ${Engine.fingerprint(it)})" } ?: if (o.legacy) "  (legacy format, unsigned)" else "  (unsigned)"))
                }
                else -> { println(USAGE); return 1 }
            }
            return 0
        } catch (e: Scf5Exception) { System.err.println("Error: " + Engine.message(e)); return 2 }
        catch (e: Exception) { System.err.println("Error: ${e.message}"); return 3 }
    }
}
