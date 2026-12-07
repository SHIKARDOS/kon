package com.shikardos.shikardos_audio

import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Нативное шифрование KON: блобы (AES-256-GCM чанками по 512 КБ) и локальные
 * файлы истории (формат KF1). Тяжёлая работа уходит на ОДИН фоновый поток —
 * UI-поток Android не блокируется ни на байт.
 *
 * Байтовый формат на 100 % повторяет чистый Dart из kon_blob.dart/kon_history.dart:
 *  • блоб: на каждый кусок 512 КБ открытого текста — nonce(12) + шифротекст +
 *    GCM-тег(16). nonce = nonceSeed(8 байт) + chunkIndex(4 байта, big-endian).
 *  • KF1: `KF1`(3 байта) + nonce(12) + шифротекст + GCM-тег(16).
 * Поэтому нативный и Dart-путь дают байт-в-байт одинаковый результат.
 */
class KonNativeCrypto(messenger: BinaryMessenger) {
    companion object {
        const val CHANNEL = "kon/native_crypto"

        private const val BLOB_CHUNK = 512 * 1024
        private const val NONCE_BYTES = 12
        private const val GCM_TAG_BYTES = 16
        private val KF1_MAGIC = byteArrayOf(0x4b, 0x46, 0x31) // "KF1"
        private val KF2_MAGIC = byteArrayOf(0x4b, 0x46, 0x32) // "KF2" (потоковый)
        private const val HEX = "0123456789abcdef"
    }

    private val executor: ExecutorService = Executors.newSingleThreadExecutor()

    init {
        MethodChannel(messenger, CHANNEL).setMethodCallHandler { call, result ->
            executor.execute {
                try {
                    when (call.method) {
                        "sha256File" -> result.success(sha256File(call))
                        "encryptBlobFile" -> result.success(encryptBlobFile(call))
                        "decryptBlobFile" -> result.success(decryptBlobFile(call))
                        "packHistoryFile" -> result.success(packHistoryFile(call))
                        "unpackHistoryFile" -> {
                            unpackHistoryFile(call)
                            result.success(true)
                        }
                        else -> result.notImplemented()
                    }
                } catch (t: Throwable) {
                    result.error("kon_native_crypto", t.message ?: t.javaClass.simpleName, null)
                }
            }
        }
    }

    private fun key32(call: MethodCall): SecretKeySpec {
        val key = requireNotNull(call.argument<ByteArray>("key")) { "missing key" }
        require(key.size == 32) { "AES key must be 256 bits" }
        return SecretKeySpec(key, "AES")
    }

    private fun nonceFor(seed: ByteArray, index: Int): ByteArray {
        require(seed.size == 8) { "blob nonce seed must be 8 bytes" }
        return byteArrayOf(
            seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7],
            ((index ushr 24) and 0xff).toByte(),
            ((index ushr 16) and 0xff).toByte(),
            ((index ushr 8) and 0xff).toByte(),
            (index and 0xff).toByte(),
        )
    }

    /** SHA-256 file digest, streamed with bounded memory; returned as lowercase hex. */
    private fun sha256File(call: MethodCall): String {
        val input = File(requireNotNull(call.argument<String>("path")))
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(input).use { stream ->
            val buffer = ByteArray(BLOB_CHUNK)
            while (true) {
                val count = stream.read(buffer)
                if (count < 0) break
                if (count > 0) digest.update(buffer, 0, count)
            }
        }
        return digest.digest().toHex()
    }

    /**
     * Шифрует блоб целиком в [outputPath]. Возвращает SHA-256 ОТКРЫТОГО текста
     * (hex) и размер шифротекста — ровно как считает Dart.
     */
    private fun encryptBlobFile(call: MethodCall): Map<String, Any> {
        val input = File(requireNotNull(call.argument<String>("inputPath")))
        val output = File(requireNotNull(call.argument<String>("outputPath")))
        val key = key32(call)
        val nonceSeed = requireNotNull(call.argument<ByteArray>("nonceSeed")) { "missing nonceSeed" }

        val sha = MessageDigest.getInstance("SHA-256")
        var cipherSize = 0L
        FileInputStream(input).use { ins ->
            FileOutputStream(output).use { out ->
                val buf = ByteArray(BLOB_CHUNK)
                var index = 0
                while (true) {
                    var used = 0
                    while (used < buf.size) {
                        val n = ins.read(buf, used, buf.size - used)
                        if (n < 0) break
                        used += n
                    }
                    if (used == 0) break
                    sha.update(buf, 0, used)
                    val nonce = nonceFor(nonceSeed, index)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
                    val box = cipher.doFinal(buf, 0, used) // шифротекст + GCM-тег(16)
                    out.write(nonce)
                    out.write(box)
                    cipherSize += NONCE_BYTES + box.size
                    index++
                }
            }
        }
        return mapOf(
            "sha256Hex" to sha.digest().toHex(),
            "cipherSize" to cipherSize,
        )
    }

    /**
     * Расшифровывает блоб целиком. Проверяет SHA-256 открытого текста (если
     * передан [expectedSha256Hex]) и при несовпадении или ошибке GCM-тега
     * удаляет [outputPath] и бросает ошибку. Возвращает SHA-256 (hex).
     */
    private fun decryptBlobFile(call: MethodCall): String {
        val input = File(requireNotNull(call.argument<String>("inputPath")))
        val output = File(requireNotNull(call.argument<String>("outputPath")))
        val key = key32(call)
        val expectedHex = call.argument<String>("expectedSha256Hex").orEmpty()

        try {
            val sha = MessageDigest.getInstance("SHA-256")
            val total = input.length()
            val fullRecord = (BLOB_CHUNK + NONCE_BYTES + GCM_TAG_BYTES).toLong()
            val fullChunks = total / fullRecord
            val rem = total % fullRecord

            FileInputStream(input).use { ins ->
                FileOutputStream(output).use { out ->
                    val nonce = ByteArray(NONCE_BYTES)
                    repeat(fullChunks.toInt()) {
                        readFully(ins, nonce)
                        val ct = ByteArray(BLOB_CHUNK + GCM_TAG_BYTES)
                        readFully(ins, ct)
                        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
                        val plain = cipher.doFinal(ct)
                        sha.update(plain)
                        out.write(plain)
                    }
                    if (rem > 0L) {
                        require(rem >= (NONCE_BYTES + GCM_TAG_BYTES)) { "truncated blob chunk" }
                        readFully(ins, nonce)
                        val plainLen = (rem - (NONCE_BYTES + GCM_TAG_BYTES)).toInt()
                        val ct = ByteArray(plainLen + GCM_TAG_BYTES)
                        readFully(ins, ct)
                        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
                        val plain = cipher.doFinal(ct)
                        sha.update(plain)
                        out.write(plain)
                    }
                }
            }

            val actualHex = sha.digest().toHex()
            if (expectedHex.isNotEmpty() && !expectedHex.equals(actualHex, ignoreCase = true)) {
                throw IllegalStateException("blob SHA-256 mismatch")
            }
            return actualHex
        } catch (t: Throwable) {
            output.delete()
            throw t
        }
    }

    /**
     * Шифрует локальный файл истории в формат KF2 (ПОТОКОВЫЙ, чанками 512 КБ).
     * [hashChunks] — вернуть SHA-256 каждого куска открытого текста.
     *
     * Старый KF1 шифровал весь файл одним GCM (`cipher.update`+`doFinal`),
     * из-за чего JVM буферизовал сотни МБ шифротекста и на 32-битном планшете
     * падал по OOM (SIGABRT). KF2 повторяет потоковый формат блоба: каждый кусок
     * шифруется отдельным GCM (`doFinal` на кусок), память не растёт с файлом.
     */
    private fun packHistoryFile(call: MethodCall): List<ByteArray> {
        val input = File(requireNotNull(call.argument<String>("inputPath")))
        val output = File(requireNotNull(call.argument<String>("outputPath")))
        val key = key32(call)
        val collect = call.argument<Boolean>("hashChunks") == true

        val seed = ByteArray(8)
        SecureRandom().nextBytes(seed)

        val hashes = ArrayList<ByteArray>()
        val hash = MessageDigest.getInstance("SHA-256")
        FileInputStream(input).use { ins ->
            FileOutputStream(output).use { out ->
                out.write(KF2_MAGIC)
                out.write(seed)
                val buf = ByteArray(BLOB_CHUNK)
                var index = 0
                while (true) {
                    var used = 0
                    while (used < buf.size) {
                        val n = ins.read(buf, used, buf.size - used)
                        if (n < 0) break
                        used += n
                    }
                    if (used == 0) break
                    if (collect) {
                        hash.update(buf, 0, used)
                        hashes.add(hash.digest())
                    }
                    val nonce = nonceFor(seed, index)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
                    val box = cipher.doFinal(buf, 0, used) // шифротекст + GCM-тег(16)
                    out.write(nonce)
                    out.write(box)
                    index++
                }
            }
        }
        return hashes
    }

    /**
     * Расшифровывает локальный файл истории. Читает и новый KF2 (потоковый), и
     * старый KF1 (один GCM на весь файл) — старые вложения остаются читаемыми.
     * При ошибке GCM-тега или неверном заголовке удаляет [outputPath] и бросает.
     */
    private fun unpackHistoryFile(call: MethodCall) {
        val input = File(requireNotNull(call.argument<String>("inputPath")))
        val output = File(requireNotNull(call.argument<String>("outputPath")))
        val key = key32(call)

        try {
            val total = input.length()
            require(total >= 15 + GCM_TAG_BYTES) { "short encrypted attachment" }
            FileInputStream(input).use { ins ->
                val magic = ByteArray(3)
                readFully(ins, magic)
                val isV2 = magic[0] == KF2_MAGIC[0] &&
                    magic[1] == KF2_MAGIC[1] &&
                    magic[2] == KF2_MAGIC[2]
                if (isV2) {
                    // KF2: потоковый, каждый кусок своим nonce(seed+index)+тегом.
                    val seed = ByteArray(8)
                    readFully(ins, seed)
                    FileOutputStream(output).use { out ->
                        var offset = 11L
                        while (offset < total) {
                            val nonce = ByteArray(NONCE_BYTES)
                            readFully(ins, nonce)
                            val rem = total - offset - NONCE_BYTES
                            require(rem >= GCM_TAG_BYTES) { "truncated KF2 chunk" }
                            val ctLen = minOf(
                                (BLOB_CHUNK + GCM_TAG_BYTES).toLong(), rem,
                            ).toInt()
                            val ct = ByteArray(ctLen)
                            readFully(ins, ct)
                            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
                            val plain = cipher.doFinal(ct)
                            out.write(plain)
                            offset += NONCE_BYTES + ctLen
                        }
                    }
                } else {
                    // KF1 (старый): один GCM на весь файл.
                    val nonce = ByteArray(NONCE_BYTES)
                    readFully(ins, nonce)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
                    val ctLen = total - 15 - GCM_TAG_BYTES
                    FileOutputStream(output).use { out ->
                        val buf = ByteArray(BLOB_CHUNK)
                        var remaining = ctLen
                        while (remaining > 0) {
                            val want = minOf(buf.size.toLong(), remaining).toInt()
                            val n = ins.read(buf, 0, want)
                            if (n < 0) throw IllegalStateException("truncated attachment")
                            cipher.update(buf, 0, n)?.let { out.write(it) }
                            remaining -= n
                        }
                        val tag = ByteArray(GCM_TAG_BYTES)
                        readFully(ins, tag)
                        out.write(cipher.doFinal(tag)) // проверяет GCM-тег
                    }
                }
            }
        } catch (t: Throwable) {
            output.delete()
            throw t
        }
    }

    private fun readFully(ins: FileInputStream, buf: ByteArray, off: Int = 0, len: Int = buf.size) {
        var read = 0
        while (read < len) {
            val n = ins.read(buf, off + read, len - read)
            if (n < 0) throw IllegalStateException("unexpected end of file")
            read += n
        }
    }

    private fun ByteArray.toHex(): String {
        val sb = StringBuilder(size * 2)
        for (b in this) {
            val v = b.toInt() and 0xff
            sb.append(HEX[v ushr 4])
            sb.append(HEX[v and 0x0f])
        }
        return sb.toString()
    }
}
