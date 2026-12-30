package com.suyiiyii.live_record

import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.random.Random

/** Zero-transcode single-stream Ogg/Opus repacker (RFC 7845 / RFC 6716). */
object OggRepacker {
    data class PackResult(val file: File, val totalSamples48k: Long, val packetCount: Int, val bytes: Long) {
        val durationMs: Long get() = totalSamples48k / 48L
    }

    private val CRC = IntArray(256) { i ->
        var r = i shl 24
        repeat(8) { r = if (r and 0x80000000.toInt() != 0) (r shl 1) xor 0x04c11db7 else r shl 1 }
        r
    }

    private val OPUS_HEAD_MAGIC = "OpusHead".toByteArray(Charsets.US_ASCII)
    private val OPUS_TAGS_MAGIC = "OpusTags".toByteArray(Charsets.US_ASCII)

    private fun startsWith(data: ByteArray, prefix: ByteArray): Boolean {
        if (data.size < prefix.size) return false
        for (i in prefix.indices) if (data[i] != prefix[i]) return false
        return true
    }

    fun opusPacketSamples48k(packet: ByteArray): Long {
        if (packet.isEmpty()) return 0L
        val toc = packet[0].toInt() and 0xFF
        val config = (toc ushr 3) and 0x1F
        val frameSamples: Long = when {
            config < 12 -> when (config % 4) { 0 -> 480L; 1 -> 960L; 2 -> 1920L; else -> 2880L }
            config < 16 -> if (config % 2 == 0) 480L else 960L
            else -> when (config % 4) { 0 -> 120L; 1 -> 240L; 2 -> 480L; else -> 960L }
        }
        val frameCount: Int = when (toc and 0x03) {
            0 -> 1
            1, 2 -> 2
            else -> if (packet.size >= 2) (packet[1].toInt() and 0x3F) else 1
        }
        return frameSamples * frameCount
    }

    private fun defaultOpusHead(): ByteArray = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN)
        .put(OPUS_HEAD_MAGIC).put(1).put(1).putShort(0).putInt(16000).putShort(0).put(0).array()

    private fun buildOpusTags(): ByteArray {
        val vendor = "AllDayRec-GDrive".toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(8 + 4 + vendor.size + 4).order(ByteOrder.LITTLE_ENDIAN)
            .put(OPUS_TAGS_MAGIC).putInt(vendor.size).put(vendor).putInt(0).array()
    }

    private fun readPreSkip(opusHead: ByteArray): Long =
        if (opusHead.size < 12) 0L else (opusHead[10].toInt() and 0xFF).toLong() or ((opusHead[11].toInt() and 0xFF).toLong() shl 8)

    private fun buildPage(packets: List<ByteArray>, flags: Int, granule: Long, serial: Int, seq: Int): ByteArray {
        val lacing = ByteArrayOutputStream()
        for (p in packets) {
            var n = p.size
            while (true) { lacing.write(minOf(n, 255)); if (n < 255) break; n -= 255 }
        }
        val lace = lacing.toByteArray()
        val body = packets.sumOf { it.size }
        val out = ByteBuffer.allocate(27 + lace.size + body).order(ByteOrder.LITTLE_ENDIAN)
        out.put("OggS".toByteArray(Charsets.US_ASCII)).put(0).put(flags.toByte()).putLong(granule)
            .putInt(serial).putInt(seq).putInt(0).put(lace.size.toByte()).put(lace)
        for (p in packets) out.put(p)
        val a = out.array()
        var crc = 0
        for (b in a) crc = (crc shl 8) xor CRC[((crc ushr 24) xor (b.toInt() and 0xFF)) and 0xFF]
        ByteBuffer.wrap(a, 22, 4).order(ByteOrder.LITTLE_ENDIAN).putInt(crc)
        return a
    }

    private fun extractPackets(file: File, onPacket: (ByteArray) -> Unit) {
        val data = file.readBytes()
        var pos = 0
        val current = ByteArrayOutputStream()
        while (pos + 27 <= data.size) {
            if (data[pos] != 'O'.code.toByte() || data[pos + 1] != 'g'.code.toByte() ||
                data[pos + 2] != 'g'.code.toByte() || data[pos + 3] != 'S'.code.toByte()) { pos++; continue }
            val headerType = data[pos + 5].toInt() and 0xFF
            val numSegs = data[pos + 26].toInt() and 0xFF
            val segTableEnd = pos + 27 + numSegs
            if (segTableEnd > data.size) break
            var bodyLen = 0
            for (i in 0 until numSegs) bodyLen += data[pos + 27 + i].toInt() and 0xFF
            val pageEnd = segTableEnd + bodyLen
            if (pageEnd > data.size) break
            if ((headerType and 0x01) == 0 && current.size() > 0) current.reset()
            var bodyPos = segTableEnd
            for (i in 0 until numSegs) {
                val segLen = data[pos + 27 + i].toInt() and 0xFF
                if (segLen > 0) { current.write(data, bodyPos, segLen); bodyPos += segLen }
                if (segLen < 255) {
                    val pkt = current.toByteArray(); current.reset()
                    if (pkt.isNotEmpty()) onPacket(pkt)
                }
            }
            pos = pageEnd
        }
    }

    fun pack(inputs: List<File>, outFile: File): PackResult {
        var opusHead: ByteArray? = null
        var preSkip = 0L; var totalSamples = 0L; var packetCount = 0; var headersWritten = false
        val serial = Random.nextInt().let { if (it == 0) 0x41445231 else it }
        var seq = 2
        val pending = mutableListOf<ByteArray>()
        var pendingBytes = 0; var pendingSegs = 0; var pendingGranule = 0L
        var prevBatch: List<ByteArray>? = null; var prevGranule = 0L
        outFile.parentFile?.mkdirs()
        BufferedOutputStream(FileOutputStream(outFile), 65536).use { out ->
            fun ensureHeaders() {
                if (headersWritten) return
                val head = opusHead ?: defaultOpusHead()
                preSkip = readPreSkip(head)
                out.write(buildPage(listOf(head), 0x02, 0L, serial, 0))
                out.write(buildPage(listOf(buildOpusTags()), 0x00, 0L, serial, 1))
                headersWritten = true
            }
            fun flushPending() {
                if (pending.isEmpty()) return
                ensureHeaders()
                prevBatch?.let { prev -> out.write(buildPage(prev, 0x00, prevGranule, serial, seq++)) }
                prevBatch = pending.toList(); prevGranule = pendingGranule
                pending.clear(); pendingBytes = 0; pendingSegs = 0
            }
            for (f in inputs) {
                if (!f.isFile || f.length() == 0L) continue
                extractPackets(f) { pkt ->
                    when {
                        startsWith(pkt, OPUS_HEAD_MAGIC) -> if (opusHead == null) opusHead = pkt
                        startsWith(pkt, OPUS_TAGS_MAGIC) -> {}
                        else -> {
                            val samples = opusPacketSamples48k(pkt)
                            if (samples <= 0L) return@extractPackets
                            ensureHeaders()
                            val segs = pkt.size / 255 + 1
                            if (pending.isNotEmpty() && (pending.size >= 25 || pendingBytes + pkt.size > 4096 || pendingSegs + segs > 250)) flushPending()
                            totalSamples += samples; packetCount++
                            pending += pkt; pendingBytes += pkt.size; pendingSegs += segs
                            pendingGranule = preSkip + totalSamples
                        }
                    }
                }
            }
            flushPending()
            val last = prevBatch ?: throw IllegalStateException("No Opus audio packets found")
            if (packetCount == 0) throw IllegalStateException("No Opus audio packets found")
            out.write(buildPage(last, 0x04, prevGranule, serial, seq))
            out.flush()
        }
        return PackResult(outFile, totalSamples, packetCount, outFile.length())
    }
}
