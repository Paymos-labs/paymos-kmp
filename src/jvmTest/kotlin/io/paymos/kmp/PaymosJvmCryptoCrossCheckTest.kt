package io.paymos.kmp

import java.security.MessageDigest
import java.util.Base64
import java.util.Random
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class PaymosJvmCryptoCrossCheckTest {

    @Test
    fun pureKotlinSha256MatchesJdkMessageDigestAcrossAllEdgeAndRandomInputs() {
        val rng = Random(20261214L)
        val lengths = (0..260).toList() + listOf(511, 512, 513, 1024, 4096, 8193)
        for (len in lengths) {
            val data = ByteArray(len)
            rng.nextBytes(data)

            val expected = MessageDigest.getInstance("SHA-256").digest(data)
            val actual = PaymosCrypto.sha256(data)
            assertContentEquals(expected, actual, "SHA-256 mismatch at length $len")
        }
    }

    @Test
    fun pureKotlinHmacSha256MatchesJdkMacAcrossShortBlockAndLongKeys() {
        val rng = Random(20261215L)
        val keyLengths = listOf(1, 16, 32, 63, 64, 65, 100, 128, 256)
        val msgLengths = listOf(0, 1, 55, 56, 63, 64, 65, 128, 512)

        for (kLen in keyLengths) {
            val key = ByteArray(kLen)
            rng.nextBytes(key)
            for (mLen in msgLengths) {
                val msg = ByteArray(mLen)
                rng.nextBytes(msg)

                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(key, "HmacSHA256"))
                val expected = mac.doFinal(msg)

                val actual = PaymosCrypto.hmacSha256(key, msg)
                assertContentEquals(expected, actual, "HMAC-SHA256 mismatch for keyLen=$kLen msgLen=$mLen")
                assertEquals(
                    Base64.getEncoder().encodeToString(expected),
                    PaymosCrypto.hmacSha256Base64(key, msg),
                    "Base64 HMAC mismatch for keyLen=$kLen msgLen=$mLen",
                )
            }
        }
    }

    @Test
    fun pureKotlinBase64MatchesJdkBase64AcrossBoundaryLengths() {
        val rng = Random(20261216L)
        for (len in 0..100) {
            val data = ByteArray(len)
            rng.nextBytes(data)
            assertEquals(
                Base64.getEncoder().encodeToString(data),
                PaymosCrypto.base64Encode(data),
                "Base64 mismatch at length $len",
            )
        }
    }
}
