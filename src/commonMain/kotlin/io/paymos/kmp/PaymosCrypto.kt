package io.paymos.kmp

/**
 * Pure-Kotlin, zero-dependency cryptographic and encoding primitives shared across all KMP targets.
 *
 * Implements FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 standard Base64 encoding,
 * strict lowercase hexadecimal encoding/decoding, and constant-time byte array comparison.
 */
public object PaymosCrypto {
    private val SHA256_K = intArrayOf(
        0x428a2f98, 0x71374491, 0xb5c0fbcf.toInt(), 0xe9b5dba5.toInt(),
        0x3956c25b, 0x59f111f1, 0x923f82a4.toInt(), 0xab1c5ed5.toInt(),
        0xd807aa98.toInt(), 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe.toInt(), 0x9bdc06a7.toInt(), 0xc19bf174.toInt(),
        0xe49b69c1.toInt(), 0xefbe4786.toInt(), 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152.toInt(), 0xa831c66d.toInt(), 0xb00327c8.toInt(), 0xbf597fc7.toInt(),
        0xc6e00bf3.toInt(), 0xd5a79147.toInt(), 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e.toInt(), 0x92722c85.toInt(),
        0xa2bfe8a1.toInt(), 0xa81a664b.toInt(), 0xc24b8b70.toInt(), 0xc76c51a3.toInt(),
        0xd192e819.toInt(), 0xd6990624.toInt(), 0xf40e3585.toInt(), 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814.toInt(), 0x8cc70208.toInt(),
        0x90befffa.toInt(), 0xa4506ceb.toInt(), 0xbef9a3f7.toInt(), 0xc67178f2.toInt(),
    )

    private const val HEX_LOWER: String = "0123456789abcdef"
    private const val BASE64_ALPHABET: String =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val HMAC_BLOCK_SIZE: Int = 64

    /** Computes the 32-byte FIPS 180-4 SHA-256 digest of [data]. */
    public fun sha256(data: ByteArray): ByteArray {
        val digest = Sha256Digest()
        digest.update(data, 0, data.size)
        return digest.finish()
    }

    /** Computes the 64-character lowercase hexadecimal SHA-256 digest of [data]. */
    public fun sha256Hex(data: ByteArray): String = hexEncodeLower(sha256(data))

    /**
     * Computes the 64-character lowercase hexadecimal SHA-256 digest of strictly UTF-8 encoded [text].
     * Throws [IllegalArgumentException] if [text] contains lone UTF-16 surrogates.
     */
    public fun sha256Utf8Hex(text: String): String = sha256Hex(encodeUtf8Strict(text))

    /** Computes the 32-byte RFC 2104 HMAC-SHA256 MAC of [message] under [key]. */
    public fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray =
        hmacSha256Parts(key, message, null)

    /**
     * Computes RFC 2104 HMAC-SHA256 over the concatenation of [first] and [second]
     * without copying them into an intermediate combined byte array.
     */
    internal fun hmacSha256Parts(key: ByteArray, first: ByteArray, second: ByteArray?): ByteArray {
        val keyBlock = ByteArray(HMAC_BLOCK_SIZE)
        val ipad = ByteArray(HMAC_BLOCK_SIZE)
        val opad = ByteArray(HMAC_BLOCK_SIZE)
        var innerDigest: ByteArray? = null
        try {
            if (key.size > HMAC_BLOCK_SIZE) {
                val hashedKey = sha256(key)
                hashedKey.copyInto(keyBlock, destinationOffset = 0)
                hashedKey.fill(0)
            } else {
                key.copyInto(keyBlock, destinationOffset = 0)
            }

            for (i in 0 until HMAC_BLOCK_SIZE) {
                val kb = keyBlock[i].toInt() and 0xff
                ipad[i] = (kb xor 0x36).toByte()
                opad[i] = (kb xor 0x5c).toByte()
            }

            val inner = Sha256Digest()
            inner.update(ipad, 0, HMAC_BLOCK_SIZE)
            inner.update(first, 0, first.size)
            if (second != null && second.isNotEmpty()) {
                inner.update(second, 0, second.size)
            }
            innerDigest = inner.finish()

            val outer = Sha256Digest()
            outer.update(opad, 0, HMAC_BLOCK_SIZE)
            outer.update(innerDigest, 0, innerDigest.size)
            return outer.finish()
        } finally {
            keyBlock.fill(0)
            ipad.fill(0)
            opad.fill(0)
            innerDigest?.fill(0)
        }
    }

    /** Computes the lowercase hexadecimal RFC 2104 HMAC-SHA256 of [message] under [key]. */
    public fun hmacSha256Hex(key: ByteArray, message: ByteArray): String =
        hexEncodeLower(hmacSha256(key, message))

    /** Computes the standard RFC 4648 Base64-encoded HMAC-SHA256 of [message] under [key]. */
    public fun hmacSha256Base64(key: ByteArray, message: ByteArray): String =
        base64Encode(hmacSha256(key, message))

    /** Encodes [data] using standard RFC 4648 Base64 with `=` padding. */
    public fun base64Encode(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val outLenLong = ((data.size.toLong() + 2L) / 3L) * 4L
        if (outLenLong > Int.MAX_VALUE.toLong()) {
            throw IllegalArgumentException("Input byte array too large for Base64 encoding")
        }
        val out = CharArray(outLenLong.toInt())
        var i = 0
        var o = 0
        val fullTriples = (data.size / 3) * 3
        while (i < fullTriples) {
            val b0 = data[i++].toInt() and 0xff
            val b1 = data[i++].toInt() and 0xff
            val b2 = data[i++].toInt() and 0xff
            val triple = (b0 shl 16) or (b1 shl 8) or b2
            out[o++] = BASE64_ALPHABET[(triple ushr 18) and 0x3f]
            out[o++] = BASE64_ALPHABET[(triple ushr 12) and 0x3f]
            out[o++] = BASE64_ALPHABET[(triple ushr 6) and 0x3f]
            out[o++] = BASE64_ALPHABET[triple and 0x3f]
        }
        val rem = data.size - fullTriples
        if (rem == 1) {
            val b0 = data[i].toInt() and 0xff
            out[o++] = BASE64_ALPHABET[(b0 ushr 2) and 0x3f]
            out[o++] = BASE64_ALPHABET[(b0 shl 4) and 0x3f]
            out[o++] = '='
            out[o] = '='
        } else if (rem == 2) {
            val b0 = data[i].toInt() and 0xff
            val b1 = data[i + 1].toInt() and 0xff
            val pair = (b0 shl 8) or b1
            out[o++] = BASE64_ALPHABET[(pair ushr 10) and 0x3f]
            out[o++] = BASE64_ALPHABET[(pair ushr 4) and 0x3f]
            out[o++] = BASE64_ALPHABET[(pair shl 2) and 0x3f]
            out[o] = '='
        }
        return out.concatToString()
    }

    /** Encodes [data] to a lowercase hexadecimal string. */
    public fun hexEncodeLower(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val outLenLong = data.size.toLong() * 2L
        if (outLenLong > Int.MAX_VALUE.toLong()) {
            throw IllegalArgumentException("Input byte array too large for hex encoding")
        }
        val out = CharArray(outLenLong.toInt())
        var o = 0
        for (b in data) {
            val v = b.toInt() and 0xff
            out[o++] = HEX_LOWER[v ushr 4]
            out[o++] = HEX_LOWER[v and 0x0f]
        }
        return out.concatToString()
    }

    /**
     * Decodes a strictly lowercase hexadecimal string (`0-9`, `a-f`, even length) to bytes.
     * Returns `null` if [hex] has odd length or contains uppercase letters, whitespace, or invalid chars.
     */
    public fun hexDecodeLowerStrict(hex: String): ByteArray? {
        if ((hex.length and 1) != 0) return null
        val out = ByteArray(hex.length / 2)
        var i = 0
        var o = 0
        while (i < hex.length) {
            val hi = lowerHexNibble(hex[i++])
            val lo = lowerHexNibble(hex[i++])
            if (hi < 0 || lo < 0) return null
            out[o++] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    /**
     * Constant-time byte array equality check.
     *
     * When [a] and [b] have equal length, every byte is XOR-accumulated with no early exit.
     */
    public fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    internal fun encodeUtf8Strict(text: String): ByteArray =
        try {
            text.encodeToByteArray(throwOnInvalidSequence = true)
        } catch (ex: CharacterCodingException) {
            throw IllegalArgumentException("String contains invalid UTF-16 surrogate sequence", ex)
        }

    private fun lowerHexNibble(c: Char): Int = when (c) {
        in '0'..'9' -> c.code - '0'.code
        in 'a'..'f' -> c.code - 'a'.code + 10
        else -> -1
    }

    private class Sha256Digest {
        private var h0: Int = 0x6a09e667
        private var h1: Int = 0xbb67ae85.toInt()
        private var h2: Int = 0x3c6ef372
        private var h3: Int = 0xa54ff53a.toInt()
        private var h4: Int = 0x510e527f
        private var h5: Int = 0x9b05688c.toInt()
        private var h6: Int = 0x1f83d9ab
        private var h7: Int = 0x5be0cd19

        private val block = ByteArray(64)
        private val w = IntArray(64)
        private var blockOffset: Int = 0
        private var totalBytes: Long = 0L

        fun update(data: ByteArray, offset: Int, length: Int) {
            var pos = offset
            var remaining = length
            totalBytes += length.toLong()

            if (blockOffset > 0) {
                val need = 64 - blockOffset
                val take = if (remaining < need) remaining else need
                data.copyInto(block, destinationOffset = blockOffset, startIndex = pos, endIndex = pos + take)
                blockOffset += take
                pos += take
                remaining -= take
                if (blockOffset == 64) {
                    compress(block, 0)
                    blockOffset = 0
                }
            }

            while (remaining >= 64) {
                compress(data, pos)
                pos += 64
                remaining -= 64
            }

            if (remaining > 0) {
                data.copyInto(block, destinationOffset = 0, startIndex = pos, endIndex = pos + remaining)
                blockOffset = remaining
            }
        }

        fun finish(): ByteArray {
            val bitLength = totalBytes * 8L

            block[blockOffset++] = 0x80.toByte()
            if (blockOffset > 56) {
                while (blockOffset < 64) {
                    block[blockOffset++] = 0
                }
                compress(block, 0)
                blockOffset = 0
            }
            while (blockOffset < 56) {
                block[blockOffset++] = 0
            }

            block[56] = (bitLength ushr 56).toByte()
            block[57] = (bitLength ushr 48).toByte()
            block[58] = (bitLength ushr 40).toByte()
            block[59] = (bitLength ushr 32).toByte()
            block[60] = (bitLength ushr 24).toByte()
            block[61] = (bitLength ushr 16).toByte()
            block[62] = (bitLength ushr 8).toByte()
            block[63] = bitLength.toByte()
            compress(block, 0)

            val out = ByteArray(32)
            writeBe32(out, 0, h0)
            writeBe32(out, 4, h1)
            writeBe32(out, 8, h2)
            writeBe32(out, 12, h3)
            writeBe32(out, 16, h4)
            writeBe32(out, 20, h5)
            writeBe32(out, 24, h6)
            writeBe32(out, 28, h7)

            h0 = 0
            h1 = 0
            h2 = 0
            h3 = 0
            h4 = 0
            h5 = 0
            h6 = 0
            h7 = 0
            blockOffset = 0
            totalBytes = 0L
            block.fill(0)
            w.fill(0)
            return out
        }

        private fun compress(src: ByteArray, offset: Int) {
            var p = offset
            for (i in 0 until 16) {
                w[i] = ((src[p].toInt() and 0xff) shl 24) or
                    ((src[p + 1].toInt() and 0xff) shl 16) or
                    ((src[p + 2].toInt() and 0xff) shl 8) or
                    (src[p + 3].toInt() and 0xff)
                p += 4
            }
            for (i in 16 until 64) {
                val w15 = w[i - 15]
                val w2 = w[i - 2]
                val s0 = rotr(w15, 7) xor rotr(w15, 18) xor (w15 ushr 3)
                val s1 = rotr(w2, 17) xor rotr(w2, 19) xor (w2 ushr 10)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }

            var a = h0
            var b = h1
            var c = h2
            var d = h3
            var e = h4
            var f = h5
            var g = h6
            var h = h7

            for (i in 0 until 64) {
                val bigS1 = rotr(e, 6) xor rotr(e, 11) xor rotr(e, 25)
                val ch = (e and f) xor (e.inv() and g)
                val temp1 = h + bigS1 + ch + SHA256_K[i] + w[i]
                val bigS0 = rotr(a, 2) xor rotr(a, 13) xor rotr(a, 22)
                val maj = (a and b) xor (a and c) xor (b and c)
                val temp2 = bigS0 + maj

                h = g
                g = f
                f = e
                e = d + temp1
                d = c
                c = b
                b = a
                a = temp1 + temp2
            }

            h0 += a
            h1 += b
            h2 += c
            h3 += d
            h4 += e
            h5 += f
            h6 += g
            h7 += h
        }

        private fun rotr(x: Int, n: Int): Int = (x ushr n) or (x shl (32 - n))

        private fun writeBe32(dst: ByteArray, offset: Int, value: Int) {
            dst[offset] = (value ushr 24).toByte()
            dst[offset + 1] = (value ushr 16).toByte()
            dst[offset + 2] = (value ushr 8).toByte()
            dst[offset + 3] = value.toByte()
        }
    }
}
