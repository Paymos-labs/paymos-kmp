package io.paymos.kmp

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PaymosCryptoTest {

    @Test
    fun sha256StandardFipsAndBoundaryBlockVectors() {
        // Empty input (0 bytes)
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            PaymosCrypto.sha256Hex(ByteArray(0)),
        )
        // "abc"
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            PaymosCrypto.sha256Utf8Hex("abc"),
        )
        // 55 bytes (fits padding + 8-byte length in exactly 1 block: 55 + 1 + 8 = 64)
        assertEquals(
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            PaymosCrypto.sha256Utf8Hex("a".repeat(55)),
        )
        // 56 bytes (NIST 2-block test vector: triggers second padding block)
        assertEquals(
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            PaymosCrypto.sha256Utf8Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        )
        // Exact 64-byte single block
        assertEquals(
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            PaymosCrypto.sha256Utf8Hex("a".repeat(64)),
        )
        // Exact 128-byte two blocks
        assertEquals(
            "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
            PaymosCrypto.sha256Utf8Hex("a".repeat(128)),
        )
        // UTF-8 multi-byte characters
        assertEquals(
            "a3f5de54dd98e1ad558038b1fc5805240b1e314bd45b52326766142f46d6bbb0",
            PaymosCrypto.sha256Utf8Hex("Paymos €10.50 — USDT/XAUT"),
        )
    }

    @Test
    fun hmacSha256Rfc4231VectorsIncludingLongKeys() {
        // RFC 4231 Test Case 1: 20-byte key of 0x0b, data "Hi There"
        val key1 = ByteArray(20) { 0x0b.toByte() }
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            PaymosCrypto.hmacSha256Hex(key1, "Hi There".encodeToByteArray()),
        )

        // RFC 4231 Test Case 2: key "Jefe", data "what do ya want for nothing?"
        assertEquals(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            PaymosCrypto.hmacSha256Hex("Jefe".encodeToByteArray(), "what do ya want for nothing?".encodeToByteArray()),
        )

        // RFC 4231 Test Case 6: 131-byte key (> 64-byte block size -> hashed key path!)
        val key6 = ByteArray(131) { 0xaa.toByte() }
        val data6 = "Test Using Larger Than Block-Size Key - Hash Key First".encodeToByteArray()
        assertEquals(
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            PaymosCrypto.hmacSha256Hex(key6, data6),
        )

        // RFC 4231 Test Case 7: 131-byte key + 152-byte data
        val data7 =
            "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
                .encodeToByteArray()
        assertEquals(
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            PaymosCrypto.hmacSha256Hex(key6, data7),
        )
    }

    @Test
    fun base64EncodeRfc4648Vectors() {
        assertEquals("", PaymosCrypto.base64Encode(ByteArray(0)))
        assertEquals("Zg==", PaymosCrypto.base64Encode("f".encodeToByteArray()))
        assertEquals("Zm8=", PaymosCrypto.base64Encode("fo".encodeToByteArray()))
        assertEquals("Zm9v", PaymosCrypto.base64Encode("foo".encodeToByteArray()))
        assertEquals("Zm9vYg==", PaymosCrypto.base64Encode("foob".encodeToByteArray()))
        assertEquals("Zm9vYmE=", PaymosCrypto.base64Encode("fooba".encodeToByteArray()))
        assertEquals("Zm9vYmFy", PaymosCrypto.base64Encode("foobar".encodeToByteArray()))
    }

    @Test
    fun hexEncodeAndStrictLowercaseDecode() {
        val raw = byteArrayOf(0x00, 0x0f, 0x10, 0xab.toByte(), 0xff.toByte())
        val encoded = PaymosCrypto.hexEncodeLower(raw)
        assertEquals("000f10abff", encoded)
        val decoded = PaymosCrypto.hexDecodeLowerStrict(encoded)
        assertNotNull(decoded)
        assertContentEquals(raw, decoded)

        // Reject uppercase, odd length, whitespace, invalid hex
        assertNull(PaymosCrypto.hexDecodeLowerStrict("000F"))
        assertNull(PaymosCrypto.hexDecodeLowerStrict("abc"))
        assertNull(PaymosCrypto.hexDecodeLowerStrict(" 00"))
        assertNull(PaymosCrypto.hexDecodeLowerStrict("00 "))
        assertNull(PaymosCrypto.hexDecodeLowerStrict("0g"))
    }

    @Test
    fun constantTimeEqualsChecksLengthAndAllBytes() {
        val a = byteArrayOf(1, 2, 3, 4)
        val b = byteArrayOf(1, 2, 3, 4)
        val c = byteArrayOf(1, 2, 3, 5)
        val d = byteArrayOf(1, 2, 3)

        assertTrue(PaymosCrypto.constantTimeEquals(a, b))
        assertFalse(PaymosCrypto.constantTimeEquals(a, c))
        assertFalse(PaymosCrypto.constantTimeEquals(a, d))
        assertTrue(PaymosCrypto.constantTimeEquals(ByteArray(0), ByteArray(0)))
    }
}
