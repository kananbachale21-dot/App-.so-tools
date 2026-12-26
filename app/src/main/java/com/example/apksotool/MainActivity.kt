package com.example.apksotool

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.widget.*
import brut.androlib.ApkBuilder
import brut.androlib.ApkDecoder
import brut.androlib.Config
import brut.directory.ExtFile
import capstone.Capstone
import com.android.apksig.ApkSigner
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.util.Date

class Sym(val name: String, val off: Int, val size: Int, val addr: Long) {
    override fun toString() = name
}

class MainActivity : Activity() {
    private lateinit var apkPathText: TextView
    private lateinit var outputPathText: TextView
    private lateinit var statusText: TextView
    private lateinit var search: EditText
    private lateinit var funcList: ListView
    private var apk: File? = null
    private var soBytes: ByteArray? = null
    private var all = listOf<Sym>()
    private var shown = listOf<Sym>()

    private val work get() = File(getExternalFilesDir(null), "work")
    private val decoded get() = File(work, "decoded")
    private val rebuilt get() = File(work, "rebuilt_signed.apk")

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        setContentView(R.layout.activity_main)

        apkPathText = findViewById(R.id.apkPathText)
        outputPathText = findViewById(R.id.outputPathText)
        statusText = findViewById(R.id.statusText)
        search = findViewById(R.id.search)
        funcList = findViewById(R.id.funcList)

        findViewById<Button>(R.id.btnSelect).setOnClickListener { pick(1) }
        findViewById<Button>(R.id.btnDecode).setOnClickListener { decodeApk() }
        findViewById<Button>(R.id.btnFix).setOnClickListener { rebuildApk() }
        findViewById<Button>(R.id.btnSo).setOnClickListener { pick(2) }

        search.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(s: Editable?) = refresh()
            override fun beforeTextChanged(a: CharSequence?, b: Int, c: Int, d: Int) {}
            override fun onTextChanged(a: CharSequence?, b: Int, c: Int, d: Int) {}
        })
        funcList.setOnItemClickListener { _, _, i, _ -> disasm(shown[i]) }
    }

    private fun pick(code: Int) {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply { type = "*/*"; addCategory(Intent.CATEGORY_OPENABLE) }
        startActivityForResult(i, code)
    }

    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        val uri: Uri = data?.data ?: return
        val bytes = contentResolver.openInputStream(uri)!!.use { it.readBytes() }
        if (req == 1) {
            apk = File(cacheDir, "input.apk").also { it.writeBytes(bytes) }
            apkPathText.text = "input.apk (${bytes.size} bytes)"
        } else {
            soBytes = bytes
            all = parseElf(bytes)
            refresh()
            status(".so लोड हुआ, ${all.size} फंक्शन मिले")
        }
    }

    private fun status(s: String) = runOnUiThread { statusText.text = s }

    private fun bg(f: () -> Unit) = Thread {
        try { f() } catch (e: Throwable) { status("Error: ${e}") }
    }.start()

    private fun config(): Config {
        val c = Config.getDefaultConfig()
        c.forceDelete = true
        c.aaptVersion = 2
        c.aaptPath = File(applicationInfo.nativeLibraryDir, "libaapt2.so").absolutePath
        return c
    }

    private fun decodeApk() {
        val a = apk ?: return status("पहले APK चुनें")
        bg {
            status("डिकोड हो रहा है...")
            work.mkdirs()
            ApkDecoder(config(), ExtFile(a)).decode(decoded)
            runOnUiThread { outputPathText.text = "Output: ${decoded.absolutePath}" }
            status("डिकोड हो गया:\n${decoded.absolutePath}")
        }
    }

    private fun rebuildApk() {
        bg {
            if (!decoded.exists()) return@bg status("पहले डिकोड करें")
            status("Rebuild हो रहा है...")
            val unsigned = File(work, "unsigned.apk")
            ApkBuilder(config(), ExtFile(decoded)).build(unsigned)
            status("Sign हो रहा है...")
            sign(unsigned, rebuilt)
            runOnUiThread { outputPathText.text = "Output: ${rebuilt.absolutePath}" }
            status("तैयार:\n${rebuilt.absolutePath}")
        }
    }

    private fun sign(input: File, output: File) {
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val name = X500Name("CN=Test")
        val now = System.currentTimeMillis()
        val holder = JcaX509v3CertificateBuilder(
            name, BigInteger.valueOf(now), Date(now - 86400000L), Date(now + 3650L * 86400000L), name, kp.public
        ).build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private))
        val cert = JcaX509CertificateConverter().getCertificate(holder)
        val cfg = ApkSigner.SignerConfig.Builder("key", kp.private, listOf(cert)).build()
        ApkSigner.Builder(listOf(cfg))
            .setInputApk(input).setOutputApk(output)
            .setMinSdkVersion(26)
            .setV1SigningEnabled(true).setV2SigningEnabled(true)
            .build().sign()
    }

    private fun refresh() {
        val q = search.text.toString().trim()
        shown = if (q.isEmpty()) all.take(500) else all.filter { it.name.contains(q, true) }.take(500)
        funcList.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, shown)
    }

    private fun parseElf(d: ByteArray): List<Sym> {
        val bb = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN)
        val shoff = bb.getLong(0x28).toInt()
        val shentsize = bb.getShort(0x3A).toInt()
        val shnum = bb.getShort(0x3C).toInt()
        class Sh(val type: Int, val flags: Long, val addr: Long, val off: Int, val size: Int, val link: Int, val ent: Int)
        val sh = (0 until shnum).map {
            val p = shoff + it * shentsize
            Sh(bb.getInt(p + 4), bb.getLong(p + 8), bb.getLong(p + 16), bb.getLong(p + 24).toInt(),
                bb.getLong(p + 32).toInt(), bb.getInt(p + 40), bb.getLong(p + 56).toInt())
        }
        val res = mutableListOf<Sym>()
        for (s in sh.filter { it.type == 2 || it.type == 11 }) {
            val str = sh[s.link]
            for (k in 0 until s.size / 24) {
                val p = s.off + k * 24
                val info = d[p + 4].toInt() and 0xF
                val value = bb.getLong(p + 8)
                val size = bb.getLong(p + 16).toInt()
                if (info != 2 || size <= 0 || value == 0L) continue
                var e = str.off + bb.getInt(p)
                val st = e
                while (d[e].toInt() != 0) e++
                val nm = String(d, st, e - st)
                val sec = sh.firstOrNull { it.type == 1 && (it.flags and 4L) != 0L && value >= it.addr && value < it.addr + it.size }
                    ?: continue
                res.add(Sym(nm, (value - sec.addr + sec.off).toInt(), size, value))
            }
        }
        return res.distinctBy { it.name + it.addr }.sortedBy { it.name }
    }

    private fun disasm(s: Sym) {
        val d = soBytes ?: return
        val code = d.copyOfRange(s.off, minOf(s.off + s.size, d.size))
        val sb = StringBuilder("${s.name}\n\n")
        try {
            val cs = Capstone(Capstone.CS_ARCH_ARM64, Capstone.CS_MODE_ARM)
            for (i in cs.disasm(code, s.addr)) {
                sb.append(String.format("%08x  %s %s\n", i.address, i.mnemonic, i.opStr))
            }
        } catch (e: Throwable) {
            sb.append("Disassembler error: $e\n\nRaw bytes:\n")
            code.toList().chunked(4).forEachIndexed { n, w ->
                sb.append(String.format("%08x  %s\n", s.addr + n * 4, w.joinToString(" ") { String.format("%02x", it) }))
            }
        }
        statusText.text = sb.toString()
    }
}
