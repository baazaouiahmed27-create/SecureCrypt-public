package com.securecrypt.desktop

import com.securecrypt.core.*
import java.awt.BorderLayout
import java.awt.FlowLayout
import java.awt.GridLayout
import java.io.File
import javax.swing.*

/** Minimal Swing front-end over the same engine as the CLI. UNVERIFIED visually (no display in the build environment). */
object Gui {
    fun show() = SwingUtilities.invokeLater {
        val f = JFrame("SecureCrypt — SCF5"); f.defaultCloseOperation = JFrame.EXIT_ON_CLOSE
        val file = JTextField(32); val pw = JPasswordField(20); val keyFile = JTextField(24); val signFile = JTextField(24)
        val mode = JComboBox(arrayOf("Password", "Private/Public key file", "Symmetric key file"))
        val status = JLabel(" "); val bar = JProgressBar(0, 100)
        val cancel = java.util.concurrent.atomic.AtomicBoolean(false)
        fun pick(t: JTextField) { val c = JFileChooser(); if (c.showOpenDialog(f) == JFileChooser.APPROVE_OPTION) t.text = c.selectedFile.path }
        fun row(vararg c: java.awt.Component) = JPanel(FlowLayout(FlowLayout.LEFT)).also { p -> c.forEach(p::add) }
        val browse = JButton("File…").apply { addActionListener { pick(file) } }
        val browseK = JButton("Key…").apply { addActionListener { pick(keyFile) } }
        val browseS = JButton("Sign key…").apply { addActionListener { pick(signFile) } }
        val encBtn = JButton("Encrypt"); val decBtn = JButton("Decrypt"); val stop = JButton("Cancel").apply { addActionListener { cancel.set(true) } }

        fun run(encrypt: Boolean) {
            val input = File(file.text); if (!input.isFile) { status.text = "Choose a file first."; return }
            cancel.set(false); encBtn.isEnabled = false; decBtn.isEnabled = false; status.text = "Working…"
            // كل قيم Swing تُؤخذ هنا على EDT ثم تُمرَّر للعامل الخلفي؛ لا يُقرأ أي مكوّن من doInBackground
            val pwChars = pw.password; val password = String(pwChars); java.util.Arrays.fill(pwChars, ' ')
            val keysText = keyFile.text; val signText = signFile.text; val modeIdx = mode.selectedIndex
            val total = maxOf(1L, input.length())
            object : SwingWorker<String, Int>() {
                override fun doInBackground(): String {
                    val scf = Engine.scf5(); val hooks = Hooks({ done -> val v = (done * 100 / total).toInt().coerceAtMost(100); SwingUtilities.invokeLater { bar.value = v } }, { cancel.get() })
                    try {
                        if (encrypt) {
                            val keys = keysText.split(';').map { it.trim() }.filter { it.isNotEmpty() }
                            val recipients: List<Scf5Recipient> = when (modeIdx) {
                                0 -> { if (password.length < 10) return "Password must be at least 10 characters."; listOf(Scf5Recipient.Password(password)) }
                                1 -> keys.map { Scf5Recipient.X25519(Engine.readKey(File(it))) }       // .pub files, several separated by ;
                                else -> keys.map { Scf5Recipient.Symmetric(Engine.readKey(File(it))) }
                            }
                            if (recipients.isEmpty()) return "Choose at least one key file."
                            val seed = signText.trim().takeIf { it.isNotEmpty() }?.let { Engine.readKey(File(it)) }
                            var out = File(input.path + ".scf5"); var n = 2
                            while (out.exists()) out = File(input.path + ".$n.scf5").also { n++ }      // never overwrite
                            Scf5Files.encryptFile(scf, input, out, recipients, Scf5Options(20, input.extension.takeIf { Regex("[A-Za-z0-9]{0,16}").matches(it) } ?: "", seed), hooks)
                            return "Encrypted → ${out.name}" + if (seed != null) " (signed)" else ""
                        } else {
                            val sec: DSecret = when (modeIdx) {
                                0 -> DSecret.Password(password)
                                1 -> DSecret.Priv(Engine.readKey(File(keysText.trim())))        // a .key file
                                else -> DSecret.Sym(Engine.readKey(File(keysText.trim())))
                            }
                            val dir = input.absoluteFile.parentFile
                            var base = input.nameWithoutExtension + ".decrypted"; var n = 2
                            while (File(dir, base).exists()) base = input.nameWithoutExtension + ".decrypted$n".also { n++ }
                            val o = Engine.decryptAny(scf, input, dir, base, sec, DecryptPolicy(), hooks)
                            return "Decrypted → ${o.file.name}" + (o.senderPublicKey?.let { " (signed by ${Engine.fingerprint(it)})" } ?: if (o.legacy) " (legacy format)" else "")
                        }
                    } catch (e: Scf5Exception) { return Engine.message(e) } catch (e: Exception) { return "Error: ${e.message}" }
                }
                override fun done() { status.text = get(); bar.value = 0; encBtn.isEnabled = true; decBtn.isEnabled = true }
            }.execute()
        }
        encBtn.addActionListener { run(true) }; decBtn.addActionListener { run(false) }
        val p = JPanel(GridLayout(0, 1)); p.add(row(JLabel("File"), file, browse)); p.add(row(JLabel("Method"), mode))
        p.add(row(JLabel("Password"), pw)); p.add(row(JLabel("Key file(s) ;"), keyFile, browseK)); p.add(row(JLabel("Sign (opt.)"), signFile, browseS)); p.add(row(encBtn, decBtn, stop)); p.add(bar); p.add(status)
        f.contentPane.add(p, BorderLayout.CENTER); f.pack(); f.setLocationRelativeTo(null); f.isVisible = true
    }
}
