package io.paymos.kmp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PaymosSecurityAndWebhookTest {

    private val secret = "whsec_test_secret"
    private val validBody =
        """{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}"""
    private val validSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    private val validHeader = "t=1700000000,v1=$validSig"
    private val now = 1700000000L

    // -------------------------------------------------------------------------
    // Hardened Webhook Verification Tests
    // -------------------------------------------------------------------------

    @Test
    fun webhookRejectsWhitespaceAndControlCharsWithoutTrimming() {
        val badHeaders = listOf(
            " $validHeader",
            "$validHeader ",
            "t=1700000000, v1=$validSig",
            "t= 1700000000,v1=$validSig",
            "t=1700000000,v1= $validSig",
            "t=1700000000,v1=$validSig\n",
            "t=1700000000,v1=$validSig\r",
            "t=1700000000\u0000,v1=$validSig",
            "t=1700000000,v1=$validSig\u007f",
            "t=1700000000\t,v1=$validSig",
            "t=1700000000,v1=$validSig\u0085",
            "t=1700000000,v1=$validSig\u00a0",
            "t=1700000000,v1=$validSig\ufeff",
            "t=1700000000,v1=$validSig,x=é",
        )
        for (h in badHeaders) {
            val ex = assertFailsWith<WebhookVerificationException>("Expected MALFORMED_HEADER for '$h'") {
                PaymosWebhook.verifySignature(secret, h, validBody, 300L, now)
            }
            assertEquals(WebhookErrorCode.MALFORMED_HEADER, ex.code)
        }
    }

    @Test
    fun webhookRejectsHeaderSizeAndSegmentLimits() {
        val hugeHeader = "t=1700000000,v1=$validSig,x=" + "a".repeat(4096)
        assertEquals(
            WebhookErrorCode.MALFORMED_HEADER,
            assertFailsWith<WebhookVerificationException> {
                PaymosWebhook.verifySignature(secret, hugeHeader, validBody, 300L, now)
            }.code,
        )

        val tooManySegments = "t=1700000000," + (1..32).joinToString(",") { "v1=$validSig" }
        assertEquals(
            WebhookErrorCode.MALFORMED_HEADER,
            assertFailsWith<WebhookVerificationException> {
                PaymosWebhook.verifySignature(secret, tooManySegments, validBody, 300L, now)
            }.code,
        )
    }

    @Test
    fun webhookRejectsDuplicateAndMalformedTimestamps() {
        val badTsHeaders = listOf(
            "t=1700000000,t=1700000000,v1=$validSig",
            "t=-1700000000,v1=$validSig",
            "t=+1700000000,v1=$validSig",
            "t=01700000000,v1=$validSig",
            "t=1700000000a,v1=$validSig",
            "t=99999999999999999999,v1=$validSig", // > 19 digits
            "t=9999999999999999999,v1=$validSig",  // 19 digits but > Long.MAX_VALUE
            "v1=$validSig",                        // missing t=
            "t=1700000000",                        // missing v1=
            "t=1700000000,,v1=$validSig",          // empty segment
        )
        for (h in badTsHeaders) {
            val ex = assertFailsWith<WebhookVerificationException>("Expected MALFORMED_HEADER for '$h'") {
                PaymosWebhook.verifySignature(secret, h, validBody, 300L, now)
            }
            assertEquals(WebhookErrorCode.MALFORMED_HEADER, ex.code)
        }
    }

    @Test
    fun webhookRejectsAnyMalformedV1EvenWhenAnotherV1Matches() {
        val upperSig = validSig.uppercase()
        val badHeaders = listOf(
            "t=1700000000,v1=$validSig,v1=short",
            "t=1700000000,v1=short,v1=$validSig",
            "t=1700000000,v1=$validSig,v1=$upperSig",
            "t=1700000000,v1=$validSig,v1=${validSig}00",
            "t=1700000000,v1=$validSig,v1=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        )
        for (h in badHeaders) {
            val ex = assertFailsWith<WebhookVerificationException>("Expected MALFORMED_HEADER for '$h'") {
                PaymosWebhook.verifySignature(secret, h, validBody, 300L, now)
            }
            assertEquals(WebhookErrorCode.MALFORMED_HEADER, ex.code)
        }
    }

    @Test
    fun webhookRejectsInvalidSecretConfigsAndSupportsRotation() {
        for (badSecrets in listOf(
            emptyList(),
            listOf(""),
            listOf("   "),
            listOf("whsec_ok", "bad\nsecret"),
            listOf("bad\u0000secret"),
            listOf("bad\u007fsecret"),
            listOf("bad\u0085secret"),
            listOf("bad\u00a0secret"),
            listOf("bad\ufeffsecret"),
            (1..33).map { "whsec_$it" }, // M4: > MAX_SECRETS (32)
        )) {
            val ex = assertFailsWith<WebhookVerificationException> {
                PaymosWebhook.verifySignature(badSecrets, validHeader, validBody, 300L, now)
            }
            assertEquals(WebhookErrorCode.INVALID_SECRET, ex.code)
        }

        // Rotation: second secret matches
        PaymosWebhook.verifySignature(
            secrets = listOf("whsec_old_secret", secret, "whsec_next_secret"),
            header = validHeader,
            rawBody = validBody,
            toleranceSeconds = 300L,
            nowEpochSeconds = now,
        )
        assertTrue(PaymosWebhook.isValidSignature(listOf("whsec_old", secret), validHeader, validBody.encodeToByteArray(), 300L, now))
        assertFalse(PaymosWebhook.isValidSignature(listOf("whsec_old", "whsec_other"), validHeader, validBody.encodeToByteArray(), 300L, now))
    }

    @Test
    fun webhookTimestampToleranceIsOverflowSafe() {
        // Exact boundary +/- 300s allowed
        PaymosWebhook.verifySignature(secret, validHeader, validBody, 300L, now + 300L)
        PaymosWebhook.verifySignature(secret, validHeader, validBody, 300L, now - 300L)

        // Past/future outside tolerance rejected
        assertEquals(
            WebhookErrorCode.TIMESTAMP_OUT_OF_TOLERANCE,
            assertFailsWith<WebhookVerificationException> {
                PaymosWebhook.verifySignature(secret, validHeader, validBody, 300L, now + 301L)
            }.code,
        )
        assertEquals(
            WebhookErrorCode.TIMESTAMP_OUT_OF_TOLERANCE,
            assertFailsWith<WebhookVerificationException> {
                PaymosWebhook.verifySignature(secret, validHeader, validBody, 300L, now - 301L)
            }.code,
        )

        // Overflow-safe check with Long.MAX_VALUE
        val hugeNowEx = assertFailsWith<WebhookVerificationException> {
            PaymosWebhook.verifySignature(secret, validHeader, validBody, 300L, Long.MAX_VALUE)
        }
        assertEquals(WebhookErrorCode.TIMESTAMP_OUT_OF_TOLERANCE, hugeNowEx.code)

        val hugeTsHeader = "t=${Long.MAX_VALUE},v1=$validSig"
        val hugeTsEx = assertFailsWith<WebhookVerificationException> {
            PaymosWebhook.verifySignature(secret, hugeTsHeader, validBody, 300L, 0L)
        }
        assertEquals(WebhookErrorCode.TIMESTAMP_OUT_OF_TOLERANCE, hugeTsEx.code)
    }

    @Test
    fun webhookVerifyAndParseRejectsInvalidEnvelopeEvenWithValidSignature() {
        val badBody = """{"event_id":"","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}"""
        val sig = PaymosCrypto.hmacSha256Hex(secret.encodeToByteArray(), "1700000000.$badBody".encodeToByteArray())
        val ex = assertFailsWith<WebhookVerificationException> {
            PaymosWebhook.verifyAndParse(secret, "t=1700000000,v1=$sig", badBody, 300L, now)
        }
        assertEquals(WebhookErrorCode.INVALID_PAYLOAD, ex.code)

        // M4: verifyAndParse rejects bodies > 1 MiB BEFORE HMAC / header check
        val oversizedBody = ByteArray(PaymosJson.MAX_INPUT_BYTES + 1) { 'a'.code.toByte() }
        val oversizeEx = assertFailsWith<WebhookVerificationException> {
            PaymosWebhook.verifyAndParse(secret, "malformed", oversizedBody, 300L, now)
        }
        assertEquals(WebhookErrorCode.INVALID_PAYLOAD, oversizeEx.code)
    }

    @Test
    fun loneUtf16SurrogatesThrowConsistentlyAcrossCryptoCanonicalAndWebhook() {
        val loneHigh = charArrayOf('a', 0xD83D.toChar(), 'b').concatToString()
        val loneLow = charArrayOf('a', 0xDE80.toChar(), 'b').concatToString()

        for (bad in listOf(loneHigh, loneLow)) {
            assertFailsWith<IllegalArgumentException> { PaymosCrypto.sha256Utf8Hex(bad) }
            assertFailsWith<IllegalArgumentException> { PaymosCanonical.percentEncodeRfc3986(bad) }
            assertFailsWith<IllegalArgumentException> {
                PaymosCanonical.signRequest("pk_test", "sk_test", "POST", "/v1/invoices", "", bad, 1700000000L)
            }
            assertFailsWith<IllegalArgumentException> {
                PaymosCanonical.signRequest("pk_test", bad, "GET", "/v1/time", "", ByteArray(0), 1700000000L)
            }
            assertEquals(
                WebhookErrorCode.INVALID_SECRET,
                assertFailsWith<WebhookVerificationException> {
                    PaymosWebhook.verifySignature(bad, validHeader, validBody, 300L, now)
                }.code,
            )
            assertEquals(
                WebhookErrorCode.INVALID_PAYLOAD,
                assertFailsWith<WebhookVerificationException> {
                    PaymosWebhook.verifySignature(secret, validHeader, bad, 300L, now)
                }.code,
            )
            assertEquals(
                WebhookErrorCode.INVALID_PAYLOAD,
                assertFailsWith<WebhookVerificationException> {
                    PaymosWebhook.verifyAndParse(secret, validHeader, bad, 300L, now)
                }.code,
            )
        }
    }

    // -------------------------------------------------------------------------
    // Security Validators (Base URL, Path ID, Checkout URL)
    // -------------------------------------------------------------------------

    @Test
    fun validateBaseUrlSecurityRules() {
        assertEquals("https://api.paymos.io", PaymosSecurity.validateBaseUrl("https://api.paymos.io"))
        assertEquals("https://api.paymos.io", PaymosSecurity.validateBaseUrl("https://API.PAYMOS.IO/"))
        assertEquals(
            "http://127.0.0.1:8080",
            PaymosSecurity.validateBaseUrl("http://127.0.0.1:8080", allowInsecureLocalhost = true),
        )
        assertEquals(
            "http://localhost:9000",
            PaymosSecurity.validateBaseUrl("http://localhost:9000/", allowInsecureLocalhost = true),
        )
        assertEquals(
            "http://[::1]:8080",
            PaymosSecurity.validateBaseUrl("http://[::1]:8080", allowInsecureLocalhost = true),
        )
        assertEquals(
            "https://[2001:db8::1]",
            PaymosSecurity.validateBaseUrl("https://[2001:db8::1]"),
        )
        assertEquals(
            "https://[2001:0db8:0000:0000:0000:0000:0000:0001]",
            PaymosSecurity.validateBaseUrl("https://[2001:0db8:0000:0000:0000:0000:0000:0001]"),
        )

        // Rejected base URLs
        val rejected = listOf(
            "" to false,
            "http://api.paymos.io" to false,
            "http://api.paymos.io" to true,
            "http://127.0.0.1:8080" to false,
            "http://localhost:8080" to false,
            "http://localhost.evil.example:8080" to true,
            "https://user:pass@api.paymos.io" to false,
            "https://api.paymos.io/v1" to false,
            "https://api.paymos.io?x=1" to false,
            "https://api.paymos.io#frag" to false,
            "https://api.paymos.io\n" to false,
            "https://api.paymos.io\u0085" to false,
            "https://api.paymos.io\u00a0" to false,
            "\ufeffhttps://api.paymos.io" to false,
            " https://api.paymos.io" to false,
            "ftp://api.paymos.io" to false,
            "https://api.paymos.io:00443" to false,
            "https://api.paymos.io:99999" to false,
            // M4: malformed IPv6 literals
            "https://[:]" to false,
            "https://[:::]" to false,
            "https://[1::2::3]" to false,
            "https://[1:2:3:4:5:6:7]" to false,
            "https://[1:2:3:4:5:6:7:8:9]" to false,
            "https://[12345::1]" to false,
        )
        for ((url, allowLocal) in rejected) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for base URL '$url' (allowLocal=$allowLocal)") {
                PaymosSecurity.validateBaseUrl(url, allowInsecureLocalhost = allowLocal)
            }
        }
    }

    @Test
    fun validatePathIdSecurityRules() {
        assertEquals("inv_74BPZFhr9qy9Uz2fbRkdJX", PaymosSecurity.validatePathId("inv_74BPZFhr9qy9Uz2fbRkdJX"))
        assertEquals("a".repeat(128), PaymosSecurity.validatePathId("a".repeat(128)))

        val rejected = listOf(
            "",
            "   ",
            "a".repeat(129),
            "inv/1",
            "inv\\1",
            "..",
            ".",
            "inv..1",
            "inv%2f1",
            "inv?x=1",
            "inv#frag",
            "inv 1",
            "inv\n1",
            "inv\u00001",
            "inv\u007f1",
            "inv\u00851",
            "inv\u00a01",
            "inv\ufeff1",
        )
        for (id in rejected) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for path ID '$id'") {
                PaymosSecurity.validatePathId(id, "invoiceId")
            }
        }
    }

    @Test
    fun validateCheckoutUrlSecurityRules() {
        val allowed = listOf(
            "https://checkout.paymos.io/invoice/inv_123",
            "https://pay.paymos.io/i/inv_123",
            "https://paymos.io",
            "https://paymos.io/docs/overview",
            "https://app.paymos.io/invoice/inv_123",
        )
        for (u in allowed) {
            assertEquals(u, PaymosSecurity.validateCheckoutUrl(u))
        }

        val rejected = listOf(
            "",
            "http://checkout.paymos.io/invoice/inv_123",
            "javascript:alert(1)",
            "https://checkout.paymos.io:443/invoice/inv_123",
            "https://checkout.paymos.io:8443/invoice/inv_123",
            "https://user@checkout.paymos.io/invoice/inv_123",
            "https://evil-paymos.io/invoice/inv_123",
            "https://paymos.io.evil.example/invoice/inv_123",
            "https://checkout.paymos.io./invoice/inv_123",
            "https://checkout.paymos.io/invoice/../admin",
            "https://checkout.paymos.io/invoice/%2e%2e/admin",
            "https://checkout.paymos.io/invoice/%2E%2E/admin",
            "https://checkout.paymos.io/invoice/%2fadmin",
            "https://checkout.paymos.io/invoice/%252e%252e/admin",
            "https://checkout.paymos.io/invoice/inv_1\n",
            "https://checkout.paymos.io\\invoice\\inv_1",
            " https://checkout.paymos.io/invoice/inv_1",
            // M4: unsafe chars, non-ASCII, double slash in path, malformed % and encoded controls
            "https://checkout.paymos.io/invoice/inv_1\"",
            "https://checkout.paymos.io/invoice/<script>",
            "https://checkout.paymos.io/invoice/inv`1",
            "https://checkout.paymos.io/invoice/{inv}",
            "https://checkout.paymos.io/invoice/a|b",
            "https://checkout.paymos.io/invoice/a^b",
            "https://checkout.paymos.io/invoice/é",
            "https://checkout.paymos.io//invoice/inv_1",
            "https://checkout.paymos.io/invoice/inv_1%2",
            "https://checkout.paymos.io/invoice/inv_1%ZZ",
            "https://checkout.paymos.io/invoice/inv_1%00",
            "https://checkout.paymos.io/invoice/inv_1%0a",
            "https://checkout.paymos.io/invoice/inv_1%1F",
            "https://checkout.paymos.io/invoice/inv_1%7f",
        )
        for (u in rejected) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for checkout URL '$u'") {
                PaymosSecurity.validateCheckoutUrl(u)
            }
        }
    }

    // -------------------------------------------------------------------------
    // Canonical Signing Input Guardrails & Route/Pagination Rules
    // -------------------------------------------------------------------------

    @Test
    fun canonicalSigningRejectsMalformedInputs() {
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("", "sk_test", "GET", "/v1/time", "", ByteArray(0), 1700000000L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk:colon", "sk_test", "GET", "/v1/time", "", ByteArray(0), 1700000000L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk_test\n", "sk_test", "GET", "/v1/time", "", ByteArray(0), 1700000000L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk_test", "sk_test\r\n", "GET", "/v1/time", "", ByteArray(0), 1700000000L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk_test", "sk_test\u0000", "GET", "/v1/time", "", ByteArray(0), 1700000000L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk_test", "sk_test", "GET", "v1/time", "", ByteArray(0), 1700000000L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk_test", "sk_test", "GET", "/v1/time", "limit=10", ByteArray(0), 1700000000L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk_test", "sk_test", "GET", "/v1/time", "", ByteArray(0), -1L)
        }
        // M4: non-ASCII apiKey rejected
        assertFailsWith<IllegalArgumentException> {
            PaymosCanonical.signRequest("pk_test_é", "sk_test", "GET", "/v1/time", "", ByteArray(0), 1700000000L)
        }
        // L1: SignedRequestHeaders.toString() redacts authorization & signature
        val signed = PaymosCanonical.signRequest("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", ByteArray(0), 1700000000L)
        val rendered = signed.toString()
        assertTrue(rendered.contains("[REDACTED]"))
        assertFalse(rendered.contains(signed.signature))
        assertFalse(rendered.contains("pk_test_key"))

        // M7: cancelPayload requires non-blank 1..500 char reason
        assertEquals("buyer request", PaymosRoutes.cancelPayload("buyer request").stringOrNull("reason"))
        assertFailsWith<IllegalArgumentException> { PaymosRoutes.cancelPayload("") }
        assertFailsWith<IllegalArgumentException> { PaymosRoutes.cancelPayload("   ") }
        assertFailsWith<IllegalArgumentException> { PaymosRoutes.cancelPayload("a".repeat(501)) }
    }

    @Test
    fun paginationGuardStopsAtMaxPagesAndRejectsRepeatedOrMalformedCursor() {
        var calls = 0
        val capped = PaymosPagination.iteratePages(maxPages = 2) { cursor ->
            calls++
            jsonObject {
                put("items", jsonArray(JsonString("item_$calls")))
                put("next_cursor", "cur_${calls}_next")
            }
        }.toList()
        assertEquals(listOf(JsonString("item_1"), JsonString("item_2")), capped)
        assertEquals(2, calls)

        // Clean termination on JsonNull and empty string
        val emptyCursorDone = PaymosPagination.iteratePages(maxPages = 5) {
            jsonObject {
                put("items", jsonArray(JsonString("only")))
                put("next_cursor", "")
            }
        }.toList()
        assertEquals(listOf(JsonString("only")), emptyCursorDone)

        // Repeated cursor rejected
        assertFailsWith<PaginationException> {
            PaymosPagination.iteratePages(initialCursor = "cur_a", maxPages = 10) {
                jsonObject {
                    put("items", jsonArray(JsonString("x")))
                    put("next_cursor", "cur_a")
                }
            }.toList()
        }

        // M3: blank whitespace cursor rejected
        assertFailsWith<PaginationException> {
            PaymosPagination.iteratePages(maxPages = 5) {
                jsonObject {
                    put("items", jsonArray(JsonString("x")))
                    put("next_cursor", "   ")
                }
            }.toList()
        }

        // M3: non-string cursor (number, object, array) rejected
        for (badCursor in listOf(JsonNumber(12345), jsonObject { put("k", "v") }, jsonArray(JsonString("c")))) {
            assertFailsWith<PaginationException>("Expected PaginationException for cursor $badCursor") {
                PaymosPagination.iteratePages(maxPages = 5) {
                    jsonObject {
                        put("items", jsonArray(JsonString("x")))
                        put("next_cursor", badCursor)
                    }
                }.toList()
            }
        }

        assertFailsWith<PaginationException> {
            PaymosPagination.iteratePages(maxPages = 0) { jsonObject { } }
        }
    }

    @Test
    fun allTwentyFiveCanonicalRoutesMatchContract() {
        assertEquals(PaymosRoute("GET", "/v1/time"), PaymosRoutes.systemTime())
        assertEquals(PaymosRoute("POST", "/v1/invoices"), PaymosRoutes.createInvoice())
        assertEquals(PaymosRoute("GET", "/v1/invoices/inv_1"), PaymosRoutes.getInvoice("inv_1"))
        assertEquals(PaymosRoute("GET", "/v1/invoices", ""), PaymosRoutes.listInvoices())
        assertEquals(PaymosRoute("POST", "/v1/invoices/inv_1/cancel"), PaymosRoutes.cancelInvoice("inv_1"))
        assertEquals(PaymosRoute("POST", "/v1/invoices/inv_1/confirm-payment"), PaymosRoutes.confirmInvoicePayment("inv_1"))
        assertEquals(PaymosRoute("POST", "/v1/sandbox/invoices/inv_1/simulate-payment"), PaymosRoutes.simulateInvoicePayment("inv_1"))

        assertEquals(PaymosRoute("POST", "/v1/withdrawals"), PaymosRoutes.createWithdrawal())
        assertEquals(PaymosRoute("GET", "/v1/withdrawals/wdr_1"), PaymosRoutes.getWithdrawal("wdr_1"))
        assertEquals(PaymosRoute("GET", "/v1/withdrawals", ""), PaymosRoutes.listWithdrawals())
        assertEquals(PaymosRoute("POST", "/v1/withdrawals/wdr_1/cancel"), PaymosRoutes.cancelWithdrawal("wdr_1"))
        assertEquals(PaymosRoute("POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion"), PaymosRoutes.simulateWithdrawalCompletion("wdr_1"))

        assertEquals(PaymosRoute("POST", "/v1/refunds"), PaymosRoutes.createRefund())
        assertEquals(PaymosRoute("GET", "/v1/refunds", ""), PaymosRoutes.listRefunds())
        assertEquals(PaymosRoute("GET", "/v1/refunds/wdr_2"), PaymosRoutes.getRefund("wdr_2"))
        assertEquals(PaymosRoute("POST", "/v1/sandbox/refunds/wdr_2/simulate"), PaymosRoutes.simulateRefund("wdr_2"))

        assertEquals(PaymosRoute("GET", "/v1/balances"), PaymosRoutes.getBalances())

        assertEquals(PaymosRoute("POST", "/v1/payment-channels"), PaymosRoutes.createPaymentChannel())
        assertEquals(PaymosRoute("GET", "/v1/payment-channels/pch_1"), PaymosRoutes.getPaymentChannel("pch_1"))
        assertEquals(PaymosRoute("GET", "/v1/payment-channels", ""), PaymosRoutes.listPaymentChannels())
        assertEquals(PaymosRoute("POST", "/v1/payment-channels/pch_1/block"), PaymosRoutes.blockPaymentChannel("pch_1"))
        assertEquals(PaymosRoute("POST", "/v1/payment-channels/pch_1/unblock"), PaymosRoutes.unblockPaymentChannel("pch_1"))
        assertEquals(PaymosRoute("POST", "/v1/sandbox/payment-channels/pch_1/simulate-deposit"), PaymosRoutes.simulatePaymentChannelDeposit("pch_1"))

        assertEquals(PaymosRoute("GET", "/v1/payment-channel-deposits", ""), PaymosRoutes.listPaymentChannelDeposits())
        assertEquals(PaymosRoute("GET", "/v1/payment-channel-deposits/pcd_1"), PaymosRoutes.getPaymentChannelDeposit("pcd_1"))
    }
}
