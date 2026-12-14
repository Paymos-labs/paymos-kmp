package io.paymos.kmp

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PaymosClientIntegrationTest {

    private val fixedClock: Clock = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC)

    private fun withServer(
        handler: (HttpExchange) -> Unit,
        block: (baseUrl: String) -> Unit,
    ) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val pool = Executors.newCachedThreadPool { r ->
            Thread(r, "test-http-server").apply { isDaemon = true }
        }
        server.executor = pool
        server.createContext("/") { exchange ->
            try {
                handler(exchange)
            } finally {
                exchange.close()
            }
        }
        server.start()
        try {
            block("http://127.0.0.1:${server.address.port}")
        } finally {
            server.stop(0)
            pool.shutdownNow()
        }
    }

    private fun respondJson(
        exchange: HttpExchange,
        status: Int,
        body: String,
        headers: Map<String, String> = emptyMap(),
    ) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json")
        for ((k, v) in headers) {
            exchange.responseHeaders.set(k, v)
        }
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    @Test
    fun wireSigningMatchesContractVectorsForPostBodyEmptyPostAndSortedQueryGet() {
        val captured = CopyOnWriteArrayList<Map<String, String>>()
        withServer({ exchange ->
            val rawBody = exchange.requestBody.readAllBytes()
            val query = exchange.requestURI.rawQuery?.let { "?$it" } ?: ""
            captured.add(
                mapOf(
                    "method" to exchange.requestMethod,
                    "path" to exchange.requestURI.rawPath,
                    "query" to query,
                    "body" to String(rawBody, StandardCharsets.UTF_8),
                    "authorization" to (exchange.requestHeaders.getFirst("Authorization") ?: ""),
                    "timestamp" to (exchange.requestHeaders.getFirst("X-Request-Timestamp") ?: ""),
                    "userAgent" to (exchange.requestHeaders.getFirst("User-Agent") ?: ""),
                    "accept" to (exchange.requestHeaders.getFirst("Accept") ?: ""),
                ),
            )
            respondJson(exchange, 200, """{"ok":true}""")
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    clock = fixedClock,
                ),
            ).use { client ->
                // 1. POST with exact body vector
                client.invoices.create(jsonObject { put("amount", "10.00") })
                // 2. POST with empty body (pins contract vector empty bodyHash == "")
                client.execute(PaymosRoutes.cancelInvoice("inv_74BPZFhr9qy9Uz2fbRkdJX"), null)
                // 3. GET with sorted repeated RFC3986 query params
                client.invoices.list(
                    InvoiceListOptions(
                        limit = 50,
                        statuses = listOf("paid_over", "paid"),
                        projectId = "prj/a",
                    ),
                )
                // 4. Body-less POST operations on live resources (block & simulateCompletion)
                client.paymentChannels.block("pch_1")
                client.withdrawals.simulateCompletion("wdr_1")
            }
        }

        assertEquals(5, captured.size)

        // Vector 1: POST /v1/invoices {"amount":"10.00"}
        assertEquals("POST", captured[0]["method"])
        assertEquals("/v1/invoices", captured[0]["path"])
        assertEquals("HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", captured[0]["authorization"])
        assertEquals("1700000000", captured[0]["timestamp"])
        assertEquals("paymos-kmp/1.0.0", captured[0]["userAgent"])
        assertEquals("application/json", captured[0]["accept"])

        // Vector 2: POST empty body cancel vector
        assertEquals("POST", captured[1]["method"])
        assertEquals("/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", captured[1]["path"])
        assertEquals("", captured[1]["body"])
        assertEquals("HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", captured[1]["authorization"])

        // Vector 3: GET sorted query
        assertEquals("GET", captured[2]["method"])
        assertEquals("/v1/invoices", captured[2]["path"])
        assertEquals("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", captured[2]["query"])
        assertEquals("HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", captured[2]["authorization"])

        // Body-less POSTs send empty body
        assertEquals("", captured[3]["body"])
        assertEquals("", captured[4]["body"])
    }

    @Test
    fun allTwentyFiveCanonicalOperationsHitExpectedMethodAndPath() {
        val seen = CopyOnWriteArrayList<String>()
        withServer({ exchange ->
            val key = "${exchange.requestMethod} ${exchange.requestURI.rawPath}"
            seen.add(key)
            if (exchange.requestURI.rawPath == "/v1/balances") {
                respondJson(exchange, 200, """[{"currency":"USDT","available":"100.00"}]""")
            } else {
                respondJson(exchange, 200, """{"ok":true}""")
            }
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    clock = fixedClock,
                ),
            ).use { client ->
                client.system.time()
                client.invoices.create(CreateInvoiceRequest("prj_1", "10.00", "USD"))
                client.invoices.get("inv_1")
                client.invoices.list()
                client.invoices.cancel("inv_1", "duplicate")
                client.invoices.confirmPayment("inv_1", "USDT", "TRC20")
                client.invoices.simulatePayment("inv_1", "paid")

                client.withdrawals.create(jsonObject { put("amount", "10.00") })
                client.withdrawals.get("wdr_1")
                client.withdrawals.list()
                client.withdrawals.cancel("wdr_1", "operator_cancel")
                client.withdrawals.simulateCompletion("wdr_1")

                client.refunds.create("inv_1", "full", "ref-1")
                client.refunds.list()
                client.refunds.get("wdr_2")
                client.refunds.simulate("wdr_2", "completed")

                val balances = client.balances.get()
                assertEquals(1, balances.size)

                client.paymentChannels.create(jsonObject { put("project_id", "prj_1") })
                client.paymentChannels.get("pch_1")
                client.paymentChannels.list()
                client.paymentChannels.block("pch_1")
                client.paymentChannels.unblock("pch_1")
                client.paymentChannels.simulateDeposit("pch_1", jsonObject { put("amount", "10.00") })

                client.paymentChannelDeposits.list()
                client.paymentChannelDeposits.get("pcd_1")
            }
        }

        assertEquals(
            listOf(
                "GET /v1/time",
                "POST /v1/invoices",
                "GET /v1/invoices/inv_1",
                "GET /v1/invoices",
                "POST /v1/invoices/inv_1/cancel",
                "POST /v1/invoices/inv_1/confirm-payment",
                "POST /v1/sandbox/invoices/inv_1/simulate-payment",
                "POST /v1/withdrawals",
                "GET /v1/withdrawals/wdr_1",
                "GET /v1/withdrawals",
                "POST /v1/withdrawals/wdr_1/cancel",
                "POST /v1/sandbox/withdrawals/wdr_1/simulate-completion",
                "POST /v1/refunds",
                "GET /v1/refunds",
                "GET /v1/refunds/wdr_2",
                "POST /v1/sandbox/refunds/wdr_2/simulate",
                "GET /v1/balances",
                "POST /v1/payment-channels",
                "GET /v1/payment-channels/pch_1",
                "GET /v1/payment-channels",
                "POST /v1/payment-channels/pch_1/block",
                "POST /v1/payment-channels/pch_1/unblock",
                "POST /v1/sandbox/payment-channels/pch_1/simulate-deposit",
                "GET /v1/payment-channel-deposits",
                "GET /v1/payment-channel-deposits/pcd_1",
            ),
            seen,
        )
    }

    @Test
    fun retryPolicyRetriesSafe5xxAndAll429WithRetryAfterCapAndNeverRetriesPost5xx() {
        val getAttempts = AtomicInteger(0)
        val post500Attempts = AtomicInteger(0)
        val post429Attempts = AtomicInteger(0)
        val recordedSleeps = CopyOnWriteArrayList<Long>()

        withServer({ exchange ->
            when (exchange.requestURI.rawPath) {
                "/v1/time" -> {
                    val n = getAttempts.incrementAndGet()
                    if (n < 3) {
                        respondJson(exchange, 503, """{"type":"about:blank","title":"Unavailable","status":503,"detail":"Try later","code":"unavailable"}""")
                    } else {
                        respondJson(exchange, 200, """{"server_time":1700000000}""")
                    }
                }
                "/v1/invoices" -> {
                    val n = post500Attempts.incrementAndGet()
                    respondJson(exchange, 500, """{"type":"about:blank","title":"Server Error","status":500,"detail":"Boom $n","code":"internal_error"}""")
                }
                "/v1/refunds" -> {
                    val n = post429Attempts.incrementAndGet()
                    if (n == 1) {
                        // Retry-After 120s must be capped to 60s (60_000ms)!
                        respondJson(
                            exchange,
                            429,
                            """{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Slow down","code":"rate_limited"}""",
                            headers = mapOf("Retry-After" to "120"),
                        )
                    } else {
                        respondJson(exchange, 201, """{"withdrawal_id":"wdr_ok"}""")
                    }
                }
                else -> respondJson(exchange, 404, """{}""")
            }
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    clock = fixedClock,
                    maxRetries = 2,
                    baseDelayMs = 150L,
                    sleeper = { ms -> recordedSleeps.add(ms) },
                ),
            ).use { client ->
                // GET retries 503 twice (150ms, 300ms) and succeeds on 3rd attempt
                val time = client.system.time()
                assertEquals(1700000000L, time.longOrNull("server_time"))
                assertEquals(3, getAttempts.get())

                // POST on 500 MUST NOT retry (exactly 1 attempt)
                assertFailsWith<ServerException> {
                    client.invoices.create(CreateInvoiceRequest("prj_1", "10.00", "USD"))
                }
                assertEquals(1, post500Attempts.get())

                // POST on 429 MUST retry and cap Retry-After: 120 -> 60_000ms
                val refund = client.refunds.create("inv_1", "full", "ord-1")
                assertEquals("wdr_ok", refund.stringOrNull("withdrawal_id"))
                assertEquals(2, post429Attempts.get())
            }
        }

        assertEquals(listOf(150L, 300L, 60_000L), recordedSleeps)
    }

    @Test
    fun retryPolicyRetriesGetOnTransportErrorAndNeverRetriesPostOnTransportError() {
        val getConnections = AtomicInteger(0)
        val postConnections = AtomicInteger(0)
        val serverSocket = ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"))
        val port = serverSocket.localPort
        val done = CountDownLatch(1)

        val acceptThread = Thread {
            try {
                while (!serverSocket.isClosed) {
                    val sock = serverSocket.accept()
                    val firstLine = sock.getInputStream().bufferedReader().readLine() ?: ""
                    if (firstLine.startsWith("GET ")) {
                        val n = getConnections.incrementAndGet()
                        if (n == 1) {
                            sock.close() // abrupt drop -> transport error -> GET retries
                        } else {
                            val resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                            sock.getOutputStream().write(resp.toByteArray(StandardCharsets.US_ASCII))
                            sock.close()
                        }
                    } else if (firstLine.startsWith("POST ")) {
                        postConnections.incrementAndGet()
                        sock.close() // abrupt drop -> POST MUST NOT retry
                    } else {
                        sock.close()
                    }
                }
            } catch (_: Exception) {
                // Socket closed during teardown
            } finally {
                done.countDown()
            }
        }.apply { isDaemon = true; start() }

        try {
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = "http://127.0.0.1:$port",
                    allowInsecureLocalhost = true,
                    clock = fixedClock,
                    maxRetries = 2,
                    sleeper = {},
                ),
            ).use { client ->
                val ok = client.system.time()
                assertEquals(true, ok.booleanOrNull("ok"))
                assertEquals(2, getConnections.get())

                assertFailsWith<TransportException> {
                    client.invoices.create(CreateInvoiceRequest("prj_1", "10.00", "USD"))
                }
                assertEquals(1, postConnections.get())
            }
        } finally {
            serverSocket.close()
            done.await(2, TimeUnit.SECONDS)
        }
    }

    @Test
    fun redirectsAreNeverFollowedAndNeverLeakAuthorization() {
        val targetHits = AtomicInteger(0)
        withServer({ exchange ->
            if (exchange.requestURI.rawPath == "/v1/time") {
                exchange.responseHeaders.set("Location", "/leaked-target")
                exchange.sendResponseHeaders(302, -1)
            } else {
                targetHits.incrementAndGet()
                respondJson(exchange, 200, """{"leaked":true}""")
            }
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    clock = fixedClock,
                ),
            ).use { client ->
                val ex = assertFailsWith<PaymosApiException> {
                    client.system.time()
                }
                assertEquals(302, ex.statusCode)
                assertEquals(0, targetHits.get())
            }
        }
    }

    @Test
    fun oversizedResponseBodyRejectedForBothContentLengthAndChunkedStreams() {
        withServer({ exchange ->
            val bigPayload = ("{\"d\":\"" + "x".repeat(4096) + "\"}").toByteArray(StandardCharsets.UTF_8)
            if (exchange.requestURI.rawPath == "/v1/time") {
                // Explicit Content-Length
                exchange.sendResponseHeaders(200, bigPayload.size.toLong())
                exchange.responseBody.use { it.write(bigPayload) }
            } else {
                // Chunked transfer encoding (0 = chunked in com.sun.net.httpserver)
                exchange.sendResponseHeaders(200, 0)
                exchange.responseBody.use { it.write(bigPayload) }
            }
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    maxResponseBytes = 512L,
                    maxRetries = 2,
                    sleeper = {},
                ),
            ).use { client ->
                val ex1 = assertFailsWith<TransportException> { client.system.time() }
                assertFalse(ex1.retryable)

                val ex2 = assertFailsWith<TransportException> { client.invoices.get("inv_1") }
                assertFalse(ex2.retryable)
            }
        }
    }

    @Test
    fun slowlorisBodyStallAbortsCleanlyAtRequestTimeoutDeadline() {
        val releaseServer = CountDownLatch(1)
        withServer({ exchange ->
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, 0) // chunked, headers flushed immediately
            exchange.responseBody.write("{\"partial\":".toByteArray(StandardCharsets.UTF_8))
            exchange.responseBody.flush()
            // Hold stream open far longer than client requestTimeout
            releaseServer.await(10, TimeUnit.SECONDS)
        }) { baseUrl ->
            try {
                PaymosClient(
                    PaymosClientConfig(
                        apiKey = "pk_test_key",
                        apiSecret = "sk_test_secret",
                        baseUrl = baseUrl,
                        allowInsecureLocalhost = true,
                        requestTimeout = Duration.ofMillis(250),
                        maxRetries = 0,
                    ),
                ).use { client ->
                    val startMs = System.currentTimeMillis()
                    assertFailsWith<TransportException> {
                        client.system.time()
                    }
                    val elapsedMs = System.currentTimeMillis() - startMs
                    assertTrue(
                        elapsedMs < 3_000L,
                        "Expected slowloris deadline abort near 250ms, took ${elapsedMs}ms",
                    )
                }
            } finally {
                releaseServer.countDown()
            }
        }
    }

    @Test
    fun paginationIteratesMultiplePagesAndThrowsOnRepeatedCursor() {
        withServer({ exchange ->
            val query = exchange.requestURI.rawQuery ?: ""
            when {
                query.contains("cursor=loop_cur") -> {
                    respondJson(exchange, 200, """{"items":[{"id":"inv_loop"}],"next_cursor":"loop_cur"}""")
                }
                query.contains("cursor=page2") -> {
                    respondJson(exchange, 200, """{"items":[{"id":"inv_2"}],"next_cursor":null}""")
                }
                else -> {
                    respondJson(exchange, 200, """{"items":[{"id":"inv_1"}],"next_cursor":"page2"}""")
                }
            }
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                ),
            ).use { client ->
                val all = client.invoices.iterate().toList()
                assertEquals(2, all.size)
                assertEquals("inv_1", (all[0] as JsonObject).stringOrNull("id"))
                assertEquals("inv_2", (all[1] as JsonObject).stringOrNull("id"))

                assertFailsWith<PaginationException> {
                    client.invoices.iterate(InvoiceListOptions(cursor = "loop_cur")).toList()
                }
            }
        }
    }

    @Test
    fun allNineHttpErrorStatusesAndProblemDetailsAndSecretRedaction() {
        val secretSentinel = "sk_live_never_leak_this_secret_value"
        val statuses = listOf(400, 401, 403, 404, 409, 410, 429, 500, 503)

        withServer({ exchange ->
            val status = exchange.requestURI.rawPath.substringAfterLast('/').toInt()
            val body = if (status == 400) {
                """{"type":"about:blank","title":"Bad Request","status":400,"detail":"Validation failed.","code":"validation_failed","errors":[{"code":"field_required","field":"address","message":"Required."}]}"""
            } else {
                """{"type":"about:blank","title":"Error","status":$status,"detail":"Detail $status","code":"code_$status"}"""
            }
            respondJson(exchange, status, body)
        }) { baseUrl ->
            val config = PaymosClientConfig(
                apiKey = "pk_test_key",
                apiSecret = secretSentinel,
                baseUrl = baseUrl,
                allowInsecureLocalhost = true,
                maxRetries = 0,
            )
            assertFalse(config.toString().contains(secretSentinel))

            PaymosClient(config).use { client ->
                assertFalse(client.toString().contains(secretSentinel))

                for (status in statuses) {
                    val ex = assertFailsWith<PaymosApiException> {
                        client.invoices.get(status.toString())
                    }
                    assertEquals(status, ex.statusCode)
                    assertEquals(PaymosApiException.kindForStatus(status), ex.kind)
                    assertFalse(ex.toString().contains(secretSentinel))
                    assertFalse((ex.message ?: "").contains(secretSentinel))
                    when (status) {
                        400 -> {
                            assertTrue(ex is ValidationException)
                            assertEquals(1, ex.errors.size)
                            assertEquals("address", ex.errors[0].field)
                        }
                        401 -> assertTrue(ex is AuthenticationException)
                        403 -> assertTrue(ex is PermissionException)
                        404 -> assertTrue(ex is NotFoundException)
                        409 -> assertTrue(ex is ConflictException)
                        410 -> assertTrue(ex is GoneException)
                        429 -> assertTrue(ex is RateLimitException)
                        500 -> assertTrue(ex is ServerException)
                        503 -> assertTrue(ex is UnavailableException)
                    }
                }
            }
        }
    }

    @Test
    fun refundClientSideGuardRejectsForbiddenFieldsBeforeNetworkCall() {
        val requests = AtomicInteger(0)
        withServer({ exchange ->
            requests.incrementAndGet()
            respondJson(exchange, 200, """{}""")
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                ),
            ).use { client ->
                for (field in PaymosRoutes.REFUND_FORBIDDEN_FIELDS) {
                    assertFailsWith<IllegalArgumentException> {
                        client.refunds.create(
                            jsonObject {
                                put("invoice_id", "inv_1")
                                put("mode", "full")
                                put("external_order_id", "ord_1")
                                put(field, "bad")
                            },
                        )
                    }
                }
            }
        }
        assertEquals(0, requests.get())
    }

    @Test
    fun retryAfterHttpDateHonoredAndClosedClientRejectsRequests() {
        val attempts = AtomicInteger(0)
        val recordedSleeps = CopyOnWriteArrayList<Long>()
        // Fixed clock is 1700000000 = Tue, 14 Nov 2023 22:13:20 GMT -> +5s is 22:13:25 GMT
        withServer({ exchange ->
            if (attempts.incrementAndGet() == 1) {
                respondJson(
                    exchange,
                    429,
                    """{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Wait","code":"rate_limited"}""",
                    headers = mapOf("Retry-After" to "Tue, 14 Nov 2023 22:13:25 GMT"),
                )
            } else {
                respondJson(exchange, 200, """{"server_time":1700000000}""")
            }
        }) { baseUrl ->
            val client = PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    clock = fixedClock,
                    maxRetries = 1,
                    sleeper = { ms -> recordedSleeps.add(ms) },
                ),
            )
            val result = client.system.time()
            assertEquals(1700000000L, result.longOrNull("server_time"))
            assertEquals(listOf(5_000L), recordedSleeps)

            client.close()
            assertFailsWith<IllegalStateException> {
                client.system.time()
            }
        }
    }

    @Test
    fun largeOnePointTwoMiBJsonResponseSucceedsWithDefaultTwoMiBClient() {
        // H2: PaymosClient maxResponseBytes (2 MiB) passes matching maxInputBytes to PaymosJson
        val blob = "a".repeat(1_200_000)
        val payload = """{"items":[{"data":"$blob"}],"next_cursor":null}"""
        withServer({ exchange ->
            respondJson(exchange, 200, payload)
        }) { baseUrl ->
            PaymosClient(
                apiKey = "pk_test_key",
                apiSecret = "sk_test_secret",
                baseUrl = baseUrl,
                allowInsecureLocalhost = true,
            ).use { client ->
                val page = client.invoices.list()
                val items = page.arrayOrNull("items")
                assertEquals(1, items?.size)
                assertEquals(1_200_000, (items?.get(0) as JsonObject).stringOrNull("data")?.length)
            }
        }
    }

    @Test
    fun strictRetryAfterParsingExposesUncappedSecondsRoundsUpDatesAndRejectsSignedTokens() {
        // Clock is 1700000000.250s -> Tue, 14 Nov 2023 22:13:20.250 GMT
        // Retry-After: Tue, 14 Nov 2023 22:13:22 GMT -> diff = 1750ms -> rounds UP to 2s!
        val fractionalClock = Clock.fixed(Instant.ofEpochMilli(1_700_000_000_250L), ZoneOffset.UTC)
        val recordedSleeps = CopyOnWriteArrayList<Long>()

        withServer({ exchange ->
            when (exchange.requestURI.rawPath) {
                "/v1/invoices/plus_sign" -> respondJson(
                    exchange,
                    429,
                    """{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Wait","code":"rate_limited"}""",
                    headers = mapOf("Retry-After" to "+10"),
                )
                "/v1/invoices/uncapped" -> respondJson(
                    exchange,
                    429,
                    """{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Wait","code":"rate_limited"}""",
                    headers = mapOf("Retry-After" to "180"),
                )
                "/v1/invoices/overflow" -> respondJson(
                    exchange,
                    429,
                    """{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Wait","code":"rate_limited"}""",
                    headers = mapOf("Retry-After" to "9999999999999999999999999"),
                )
                "/v1/invoices/http_date_roundup" -> respondJson(
                    exchange,
                    429,
                    """{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Wait","code":"rate_limited"}""",
                    headers = mapOf("Retry-After" to "Tue, 14 Nov 2023 22:13:22 GMT"),
                )
                else -> respondJson(exchange, 404, """{}""")
            }
        }) { baseUrl ->
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    clock = fractionalClock,
                    maxRetries = 1,
                    baseDelayMs = 150L,
                    maxRetryAfterSeconds = 60L,
                    sleeper = { ms -> recordedSleeps.add(ms) },
                ),
            ).use { client ->
                // +10 is rejected -> falls back to backoff (150ms) and retryAfterSeconds == null
                val exPlus = assertFailsWith<RateLimitException> { client.invoices.get("plus_sign") }
                assertNull(exPlus.retryAfterSeconds)

                // 180 caps sleep to 60_000ms, exposes uncapped 180L on exception
                val exUncapped = assertFailsWith<RateLimitException> { client.invoices.get("uncapped") }
                assertEquals(180L, exUncapped.retryAfterSeconds)

                // Huge overflow saturates to Long.MAX_VALUE on exception, caps sleep to 60_000ms
                val exOverflow = assertFailsWith<RateLimitException> { client.invoices.get("overflow") }
                assertEquals(Long.MAX_VALUE, exOverflow.retryAfterSeconds)

                // Sub-second HTTP-date diff (1750ms) rounds UP to 2s (2_000ms sleep & 2L on exception)
                val exDate = assertFailsWith<RateLimitException> { client.invoices.get("http_date_roundup") }
                assertEquals(2L, exDate.retryAfterSeconds)
            }
        }

        assertEquals(listOf(150L, 60_000L, 60_000L, 2_000L), recordedSleeps)
    }

    @Test
    fun invalidContentLengthHeaderThrowsNonRetryableTransportException() {
        val serverSocket = ServerSocket(0, 50, java.net.InetAddress.getByName("127.0.0.1"))
        val port = serverSocket.localPort
        val done = CountDownLatch(1)

        Thread {
            try {
                val sock = serverSocket.accept()
                sock.getInputStream().bufferedReader().readLine()
                val rawResp =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: +10\r\nConnection: close\r\n\r\n{\"ok\":true}"
                sock.getOutputStream().write(rawResp.toByteArray(StandardCharsets.US_ASCII))
                sock.close()
            } catch (_: Exception) {
                // ignore teardown
            } finally {
                done.countDown()
            }
        }.apply { isDaemon = true; start() }

        try {
            PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = "http://127.0.0.1:$port",
                    allowInsecureLocalhost = true,
                    maxRetries = 2,
                    sleeper = {},
                ),
            ).use { client ->
                val ex = assertFailsWith<TransportException> {
                    client.system.time()
                }
                assertFalse(ex.retryable)
            }
        } finally {
            serverSocket.close()
            done.await(2, TimeUnit.SECONDS)
        }
    }

    @Test
    fun concurrentCloseDuringInFlightResponseExitsCleanlyWithoutLeaking() {
        val headersSent = CountDownLatch(1)
        val releaseServer = CountDownLatch(1)
        withServer({ exchange ->
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, 0)
            exchange.responseBody.write("{\"part\":".toByteArray(StandardCharsets.UTF_8))
            exchange.responseBody.flush()
            headersSent.countDown()
            releaseServer.await(10, TimeUnit.SECONDS)
        }) { baseUrl ->
            val client = PaymosClient(
                PaymosClientConfig(
                    apiKey = "pk_test_key",
                    apiSecret = "sk_test_secret",
                    baseUrl = baseUrl,
                    allowInsecureLocalhost = true,
                    requestTimeout = Duration.ofSeconds(10),
                    maxRetries = 0,
                ),
            )
            val closer = Thread {
                headersSent.await(2, TimeUnit.SECONDS)
                Thread.sleep(50)
                client.close()
            }.apply { isDaemon = true; start() }

            try {
                val startMs = System.currentTimeMillis()
                assertFailsWith<RuntimeException> {
                    client.system.time()
                }
                val elapsed = System.currentTimeMillis() - startMs
                assertTrue(elapsed < 3_000L, "Expected fast exit on concurrent close, took ${elapsed}ms")
            } finally {
                releaseServer.countDown()
                closer.join(2_000)
                client.close()
            }
        }
    }

    @Test
    fun configUpperBoundsUserAgentRouteValidationCancelReasonAndJvmUnmodifiableAst() {
        // M6: config upper bounds
        assertFailsWith<IllegalArgumentException> {
            PaymosClientConfig("pk_test", "sk_test", connectTimeout = Duration.ofMinutes(11))
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosClientConfig("pk_test", "sk_test", requestTimeout = Duration.ofMinutes(11))
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosClientConfig("pk_test", "sk_test", baseDelayMs = 60_001L)
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosClientConfig("pk_test", "sk_test", maxRetryAfterSeconds = 3_601L)
        }
        // M4: userAgent strict printable ASCII
        assertFailsWith<IllegalArgumentException> {
            PaymosClientConfig("pk_test", "sk_test", userAgent = "paymos\r\nInjected: 1")
        }
        assertFailsWith<IllegalArgumentException> {
            PaymosClientConfig("pk_test", "sk_test", userAgent = "paymos\u0085")
        }

        // M7 & L5: cancel requires non-blank reason, malformed route rejected before URI.create
        PaymosClient("pk_test", "sk_test").use { client ->
            assertFailsWith<IllegalArgumentException> { client.invoices.cancel("inv_1", "") }
            assertFailsWith<IllegalArgumentException> { client.invoices.cancel("inv_1", "   ") }
            assertFailsWith<IllegalArgumentException> { client.withdrawals.cancel("wdr_1", "") }
            assertFailsWith<IllegalArgumentException> {
                client.execute(PaymosRoute("GET", "/v1/time bad path"))
            }
            assertFailsWith<IllegalArgumentException> {
                client.execute(PaymosRoute("GET", "/v1/time", "?bad query"))
            }
        }

        // L3: JVM reflection/Java collection cast cannot mutate JsonObject.fields or JsonArray.elements
        val obj = jsonObject { put("k", "v") }
        @Suppress("UNCHECKED_CAST")
        val javaMap = obj.fields as java.util.Map<String, JsonValue>
        assertFailsWith<UnsupportedOperationException> {
            javaMap.put("injected", JsonNull)
        }
        val arr = jsonArray(JsonString("a"))
        @Suppress("UNCHECKED_CAST")
        val javaList = arr.elements as java.util.List<JsonValue>
        assertFailsWith<UnsupportedOperationException> {
            javaList.add(JsonNull)
        }
    }
}
