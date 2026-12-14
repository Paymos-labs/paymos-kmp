package io.paymos.kmp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ConformanceVectorTest {

    // -------------------------------------------------------------------------
    // Request Signing Vectors (3 / 3 from plugins/sdk-conformance/contract.json)
    // -------------------------------------------------------------------------

    @Test
    fun requestSigningVector1_postWithBody() {
        val body = """{"amount":"10.00"}"""
        val signed = PaymosCanonical.signRequest(
            apiKey = "pk_test_key",
            apiSecret = "sk_test_secret",
            method = "POST",
            path = "/v1/invoices",
            query = "",
            body = body,
            timestamp = 1700000000L,
        )

        assertEquals(
            "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
            signed.bodySha256,
        )
        assertEquals(
            "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
            signed.signature,
        )
        assertEquals(
            "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
            signed.authorization,
        )
        assertEquals("1700000000", signed.timestamp)
        assertEquals(
            mapOf(
                "Authorization" to "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                "X-Request-Timestamp" to "1700000000",
            ),
            signed.toHeaderMap(),
        )
    }

    @Test
    fun requestSigningVector2_postWithEmptyBodyNeverHashesEmptyString() {
        val signed = PaymosCanonical.signRequest(
            apiKey = "pk_test_key",
            apiSecret = "sk_test_secret",
            method = "post",
            path = "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
            query = "",
            bodyBytes = ByteArray(0),
            timestamp = 1700000000L,
        )

        assertEquals("", signed.bodySha256)
        assertEquals(
            "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
            signed.signature,
        )
        assertEquals(
            "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
            signed.authorization,
        )
    }

    @Test
    fun requestSigningVector3_getWithSortedEncodedQuery() {
        val query = PaymosCanonical.canonicalQuery(
            listOf(
                "status" to "paid_over",
                "project_id" to "prj/a",
                "limit" to "50",
                "status" to "paid",
            ),
        )
        assertEquals("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", query)

        val signed = PaymosCanonical.signRequest(
            apiKey = "pk_test_key",
            apiSecret = "sk_test_secret",
            method = "GET",
            path = "/v1/invoices",
            query = query,
            bodyBytes = ByteArray(0),
            timestamp = 1700000000L,
        )

        assertEquals("", signed.bodySha256)
        assertEquals(
            "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
            signed.signature,
        )
    }

    // -------------------------------------------------------------------------
    // General Webhook Vector (1 / 1 from plugins/sdk-conformance/contract.json)
    // -------------------------------------------------------------------------

    @Test
    fun generalWebhookVector_multipleV1RotationHeader() {
        val secret = "whsec_test_secret"
        val header =
            "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff," +
                "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
        val rawBody =
            """{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}"""

        val event = PaymosWebhook.verifyAndParse(
            secret = secret,
            header = header,
            rawBody = rawBody,
            toleranceSeconds = 300L,
            nowEpochSeconds = 1700000000L,
        )

        assertEquals("evt_123", event.eventId)
        assertEquals("invoice.paid", event.eventType)
        assertEquals(1, event.version)
        assertEquals(1700000000L, event.occurredAt)
        assertEquals("inv_123", event.data.stringOrNull("invoice_id"))
    }

    // -------------------------------------------------------------------------
    // TON Webhook Vectors (16 / 16 from plugins/sdk-conformance/contract.json)
    // -------------------------------------------------------------------------

    private data class TonVector(
        val name: String,
        val eventId: String,
        val eventType: String,
        val version: Int,
        val header: String,
        val rawBody: String,
        val expectations: List<Pair<List<String>, JsonValue>>,
    )

    private val tonRawAddress = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"
    private val tonRawContract = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"
    private val tonFriendlyAddress = "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"
    private val tonFriendlyContract = "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs"

    @Test
    fun allSixteenTonWebhookVectorsVerifyAndParseCleanly() {
        val secret = "whsec_sdk_fixture"
        val now = 1700000000L

        val vectors = listOf(
            TonVector(
                name = "invoice_raw",
                eventId = "evt_invoice_raw",
                eventType = "invoice.paid",
                version = 1,
                header = "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
                rawBody = """{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"$tonRawAddress","contract_address":"$tonRawContract","expected":"10.50"}}}""",
                expectations = listOf(
                    listOf("payment", "address") to JsonString(tonRawAddress),
                    listOf("payment", "contract_address") to JsonString(tonRawContract),
                    listOf("payment", "expected") to JsonString("10.50"),
                    listOf("payment", "network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "withdrawal_raw",
                eventId = "evt_withdrawal_raw",
                eventType = "withdrawal.completed",
                version = 1,
                header = "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
                rawBody = """{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"$tonRawAddress"}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonRawAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "refund_raw",
                eventId = "evt_refund_raw",
                eventType = "withdrawal.completed",
                version = 1,
                header = "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
                rawBody = """{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"$tonRawAddress","first_sender":"$tonRawAddress","created_at":1700000000,"completed_at":1700000000}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonRawAddress),
                    listOf("first_sender") to JsonString(tonRawAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                    listOf("invoice_id") to JsonString("inv_1"),
                    listOf("mode") to JsonString("overpayment"),
                    listOf("external_order_id") to JsonString("refund-order-1"),
                    listOf("is_final") to JsonBoolean(true),
                    listOf("created_at") to JsonNumber(1700000000L),
                    listOf("completed_at") to JsonNumber(1700000000L),
                ),
            ),
            TonVector(
                name = "channel_deposit_raw",
                eventId = "evt_channel_deposit_raw",
                eventType = "payment_channel.deposit.confirmed",
                version = 1,
                header = "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
                rawBody = """{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"$tonRawContract","source_address":"$tonRawAddress","destination_address":"$tonRawAddress"}}""",
                expectations = listOf(
                    listOf("contract_address") to JsonString(tonRawContract),
                    listOf("source_address") to JsonString(tonRawAddress),
                    listOf("destination_address") to JsonString(tonRawAddress),
                    listOf("gross") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "invoice_friendly",
                eventId = "evt_invoice_friendly",
                eventType = "invoice.paid",
                version = 1,
                header = "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
                rawBody = """{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"$tonFriendlyAddress","contract_address":"$tonFriendlyContract","expected":"10.50"}}}""",
                expectations = listOf(
                    listOf("payment", "address") to JsonString(tonFriendlyAddress),
                    listOf("payment", "contract_address") to JsonString(tonFriendlyContract),
                    listOf("payment", "expected") to JsonString("10.50"),
                    listOf("payment", "network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "withdrawal_friendly",
                eventId = "evt_withdrawal_friendly",
                eventType = "withdrawal.completed",
                version = 1,
                header = "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
                rawBody = """{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"$tonFriendlyAddress"}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonFriendlyAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "refund_friendly",
                eventId = "evt_refund_friendly",
                eventType = "withdrawal.completed",
                version = 1,
                header = "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
                rawBody = """{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"$tonFriendlyAddress","first_sender":"$tonFriendlyAddress","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonFriendlyAddress),
                    listOf("first_sender") to JsonString(tonFriendlyAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                    listOf("invoice_id") to JsonString("inv_1"),
                    listOf("mode") to JsonString("overpayment"),
                    listOf("external_order_id") to JsonString("refund-order-1"),
                    listOf("is_final") to JsonBoolean(true),
                    listOf("created_at") to JsonNumber(1700000000L),
                    listOf("completed_at") to JsonNumber(1700000000L),
                    listOf("type") to JsonString("refund"),
                    listOf("project_id") to JsonString("prj_1"),
                ),
            ),
            TonVector(
                name = "channel_deposit_friendly",
                eventId = "evt_channel_deposit_friendly",
                eventType = "payment_channel.deposit.confirmed",
                version = 1,
                header = "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
                rawBody = """{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"$tonFriendlyContract","source_address":"$tonFriendlyAddress","destination_address":"$tonFriendlyAddress"}}""",
                expectations = listOf(
                    listOf("contract_address") to JsonString(tonFriendlyContract),
                    listOf("source_address") to JsonString(tonFriendlyAddress),
                    listOf("destination_address") to JsonString(tonFriendlyAddress),
                    listOf("gross") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "invoice_v1",
                eventId = "evt_invoice_v1",
                eventType = "invoice.paid",
                version = 1,
                header = "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
                rawBody = """{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"$tonRawAddress","contract_address":"$tonRawContract","expected":"10.50"}}}""",
                expectations = listOf(
                    listOf("payment", "address") to JsonString(tonRawAddress),
                    listOf("payment", "contract_address") to JsonString(tonRawContract),
                    listOf("payment", "expected") to JsonString("10.50"),
                    listOf("payment", "network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "withdrawal_v1",
                eventId = "evt_withdrawal_v1",
                eventType = "withdrawal.completed",
                version = 1,
                header = "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
                rawBody = """{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"$tonRawAddress"}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonRawAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "refund_v1",
                eventId = "evt_refund_v1",
                eventType = "withdrawal.completed",
                version = 1,
                header = "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
                rawBody = """{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"$tonRawAddress","first_sender":"$tonRawAddress"}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonRawAddress),
                    listOf("first_sender") to JsonString(tonRawAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                    listOf("type") to JsonString("refund"),
                    listOf("invoice_id") to JsonString("inv_1"),
                ),
            ),
            TonVector(
                name = "channel_deposit_v1",
                eventId = "evt_channel_deposit_v1",
                eventType = "payment_channel.deposit.confirmed",
                version = 1,
                header = "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
                rawBody = """{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"$tonRawContract","source_address":"$tonRawAddress","destination_address":"$tonRawAddress"}}""",
                expectations = listOf(
                    listOf("contract_address") to JsonString(tonRawContract),
                    listOf("source_address") to JsonString(tonRawAddress),
                    listOf("destination_address") to JsonString(tonRawAddress),
                    listOf("gross") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "invoice_v2",
                eventId = "evt_invoice_v2",
                eventType = "invoice.paid",
                version = 2,
                header = "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
                rawBody = """{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"$tonFriendlyAddress","contract_address":"$tonFriendlyContract","expected":"10.50"}}}""",
                expectations = listOf(
                    listOf("payment", "address") to JsonString(tonFriendlyAddress),
                    listOf("payment", "contract_address") to JsonString(tonFriendlyContract),
                    listOf("payment", "expected") to JsonString("10.50"),
                    listOf("payment", "network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "withdrawal_v2",
                eventId = "evt_withdrawal_v2",
                eventType = "withdrawal.completed",
                version = 2,
                header = "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
                rawBody = """{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"$tonFriendlyAddress"}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonFriendlyAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
            TonVector(
                name = "refund_v2",
                eventId = "evt_refund_v2",
                eventType = "withdrawal.completed",
                version = 2,
                header = "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
                rawBody = """{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"$tonFriendlyAddress","first_sender":"$tonFriendlyAddress"}}""",
                expectations = listOf(
                    listOf("destination_address") to JsonString(tonFriendlyAddress),
                    listOf("first_sender") to JsonString(tonFriendlyAddress),
                    listOf("amount") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                    listOf("type") to JsonString("refund"),
                    listOf("invoice_id") to JsonString("inv_1"),
                ),
            ),
            TonVector(
                name = "channel_deposit_v2",
                eventId = "evt_channel_deposit_v2",
                eventType = "payment_channel.deposit.confirmed",
                version = 2,
                header = "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
                rawBody = """{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"$tonFriendlyContract","source_address":"$tonFriendlyAddress","destination_address":"$tonFriendlyAddress"}}""",
                expectations = listOf(
                    listOf("contract_address") to JsonString(tonFriendlyContract),
                    listOf("source_address") to JsonString(tonFriendlyAddress),
                    listOf("destination_address") to JsonString(tonFriendlyAddress),
                    listOf("gross") to JsonString("10.50"),
                    listOf("network") to JsonString("TON"),
                    listOf("is_test") to JsonBoolean(false),
                ),
            ),
        )

        assertEquals(16, vectors.size)
        for (vec in vectors) {
            val event = PaymosWebhook.verifyAndParse(
                secret = secret,
                header = vec.header,
                rawBody = vec.rawBody,
                toleranceSeconds = 300L,
                nowEpochSeconds = now,
            )
            assertEquals(vec.eventId, event.eventId, "eventId mismatch for ${vec.name}")
            assertEquals(vec.eventType, event.eventType, "eventType mismatch for ${vec.name}")
            assertEquals(vec.version, event.version, "version mismatch for ${vec.name}")
            assertEquals(now, event.occurredAt, "occurredAt mismatch for ${vec.name}")
            for ((path, expected) in vec.expectations) {
                val actual = event.data.path(*path.toTypedArray())
                assertEquals(expected, actual, "path ${path.joinToString(".")} mismatch for ${vec.name}")
            }
        }
    }

    // -------------------------------------------------------------------------
    // Problem Details & Error Status Mapping Vectors
    // -------------------------------------------------------------------------

    @Test
    fun problemDetailsFlatAndMultiVectors() {
        val flatBody = """{"type":"about:blank","title":"Conflict","status":409,"detail":"Conflict.","code":"conflict","field":"client_request_id"}"""
        val flatEx = PaymosApiException.fromResponse(409, flatBody)
        assertTrue(flatEx is ConflictException)
        assertEquals("conflict", flatEx.kind)
        assertEquals("conflict", flatEx.errorCode)
        assertEquals("client_request_id", flatEx.field)
        assertEquals("Conflict.", flatEx.detail)
        assertTrue(flatEx.errors.isEmpty())

        val multiBody = """{"type":"about:blank","title":"Bad Request","status":400,"detail":"Validation failed.","code":"validation_failed","errors":[{"code":"field_required","field":"address","message":"Required."}]}"""
        val multiEx = PaymosApiException.fromResponse(400, multiBody)
        assertTrue(multiEx is ValidationException)
        assertEquals("validation", multiEx.kind)
        assertEquals("validation_failed", multiEx.errorCode)
        assertNull(multiEx.field)
        assertEquals(1, multiEx.errors.size)
        assertEquals(ProblemError("field_required", "address", "Required."), multiEx.errors[0])
    }

    @Test
    fun allNineContractErrorStatusesMapToTypedSubclasses() {
        val expected = listOf(
            400 to ("validation" to ValidationException::class),
            401 to ("authentication" to AuthenticationException::class),
            403 to ("permission" to PermissionException::class),
            404 to ("not_found" to NotFoundException::class),
            409 to ("conflict" to ConflictException::class),
            410 to ("gone" to GoneException::class),
            429 to ("rate_limit" to RateLimitException::class),
            500 to ("server" to ServerException::class),
            503 to ("unavailable" to UnavailableException::class),
        )
        for ((status, pair) in expected) {
            val (kind, kclass) = pair
            val ex = PaymosApiException.fromResponse(status, "", retryAfterSeconds = if (status == 429) 12L else null)
            assertEquals(kind, ex.kind)
            assertEquals(status, ex.statusCode)
            assertTrue(kclass.isInstance(ex), "Expected ${kclass.simpleName} for status $status")
            if (status == 429) {
                assertEquals(12L, ex.retryAfterSeconds)
            }
        }

        // H3: subtype hierarchy guarantees
        val ex403: PaymosApiException = PaymosApiException.fromResponse(403, "")
        assertTrue(PermissionException::class.isInstance(ex403))
        assertTrue(AuthenticationException::class.isInstance(ex403))
        assertEquals("permission", ex403.kind)

        val ex503: PaymosApiException = PaymosApiException.fromResponse(503, "")
        assertTrue(UnavailableException::class.isInstance(ex503))
        assertTrue(ServerException::class.isInstance(ex503))
        assertEquals("unavailable", ex503.kind)

        // L2: message sanitization (control chars stripped, long problem.detail capped)
        val longDetail = "line1\r\nline2\u0000\u0085" + "x".repeat(400)
        val problemJson = jsonObject {
            put("type", "about:blank")
            put("title", "Bad Request")
            put("status", 400)
            put("detail", longDetail)
            put("code", "validation_failed")
        }.toJsonString()
        val sanitizedEx = PaymosApiException.fromResponse(400, problemJson)
        val msg = sanitizedEx.message ?: ""
        assertFalse(msg.contains('\r'))
        assertFalse(msg.contains('\n'))
        assertFalse(msg.contains('\u0000'))
        assertFalse(msg.contains('\u0085'))
        assertTrue(msg.endsWith("..."))
        assertTrue(msg.length <= 280)
    }

    // -------------------------------------------------------------------------
    // Invoice Products & Refund Payload Contract Vectors
    // -------------------------------------------------------------------------

    @Test
    fun invoiceProductsPayloadOmitsNullDescriptionAndSupportsLegacyAndNullProducts() {
        val multi = CreateInvoiceRequest(
            projectId = "prj_1",
            amount = "59.00",
            currency = "USD",
            externalOrderId = "order-product-multi",
            products = listOf(
                InvoiceProductItem("Studio Pro", 2, "24.50", "One-month access"),
                InvoiceProductItem("Priority Support", 1, "12.00", null),
            ),
        ).toJsonObject()

        val products = multi.arrayOrNull("products")
        assertNotNull(products)
        assertEquals(2, products.size)
        val second = products[1] as JsonObject
        assertFalse(second.containsKey("description"))
        assertEquals("Priority Support", second.stringOrNull("title"))
        assertEquals(1, second.intOrNull("quantity"))
        assertEquals("12.00", second.stringOrNull("unit_amount"))

        val legacy = CreateInvoiceRequest("prj_1", "30.00", "USD", "order-legacy-1").toJsonObject()
        assertFalse(legacy.containsKey("products"))

        val explicitNull = CreateInvoiceRequest(
            projectId = "prj_1",
            amount = "30.00",
            currency = "USD",
            externalOrderId = "order-null-products-1",
            includeNullProducts = true,
        ).toJsonObject()
        assertEquals(JsonNull, explicitNull["products"])
    }

    @Test
    fun refundCreatePayloadEnforcesRequiredAndRejectsAllSixForbiddenFields() {
        val full = CreateRefundRequest("inv_74BPZFhr9qy9Uz2fbRkdJX", "full", "refund-order-1").toJsonObject()
        assertEquals(full, PaymosRoutes.validateRefundCreatePayload(full))

        val overpayment = CreateRefundRequest("inv_74BPZFhr9qy9Uz2fbRkdJX", "overpayment", "refund-order-2").toJsonObject()
        assertEquals(overpayment, PaymosRoutes.validateRefundCreatePayload(overpayment))

        assertFailsWith<IllegalArgumentException> {
            CreateRefundRequest("inv_1", "partial", "refund-order-3")
        }

        val forbiddenFields = listOf(
            "amount",
            "currency",
            "network",
            "destination_address",
            "address",
            "parts",
            // L4: case-insensitive rejection
            "Amount",
            "CURRENCY",
            "Destination_Address",
            "PARTS",
        )
        for (forbidden in forbiddenFields) {
            val badPayload = jsonObject {
                put("invoice_id", "inv_74BPZFhr9qy9Uz2fbRkdJX")
                put("mode", "full")
                put("external_order_id", "refund-order-1")
                put(forbidden, "injected")
            }
            assertFailsWith<IllegalArgumentException>("Expected rejection for forbidden field $forbidden") {
                PaymosRoutes.validateRefundCreatePayload(badPayload)
            }
        }
    }
}
