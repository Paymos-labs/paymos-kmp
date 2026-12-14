package io.paymos.kmp

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Duration
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** Configuration for [PaymosClient] on JVM targets (JDK 17+). */
public class PaymosClientConfig(
    public val apiKey: String,
    apiSecret: String,
    public val baseUrl: String = PaymosSdkInfo.DEFAULT_BASE_URL,
    public val allowInsecureLocalhost: Boolean = false,
    public val connectTimeout: Duration = Duration.ofSeconds(10),
    public val requestTimeout: Duration = Duration.ofSeconds(30),
    public val maxResponseBytes: Long = DEFAULT_MAX_RESPONSE_BYTES,
    public val maxRetries: Int = PaymosSdkInfo.DEFAULT_MAX_RETRIES,
    public val baseDelayMs: Long = PaymosSdkInfo.DEFAULT_BASE_DELAY_MS,
    public val maxRetryAfterSeconds: Long = DEFAULT_MAX_RETRY_AFTER_SECONDS,
    public val userAgent: String = PaymosSdkInfo.USER_AGENT,
    public val clock: Clock = Clock.systemUTC(),
    internal val sleeper: (Long) -> Unit = { ms -> Thread.sleep(ms) },
) {
    internal val secret: String = apiSecret

    public val normalizedBaseUrl: String

    init {
        PaymosCanonical.validateApiKey(apiKey)
        PaymosCanonical.validateApiSecret(apiSecret)
        normalizedBaseUrl = PaymosSecurity.validateBaseUrl(baseUrl, allowInsecureLocalhost)
        if (connectTimeout.isZero || connectTimeout.isNegative || connectTimeout > MAX_TIMEOUT) {
            throw IllegalArgumentException("connectTimeout must be > 0 and <= 10 minutes")
        }
        if (requestTimeout.isZero || requestTimeout.isNegative || requestTimeout > MAX_TIMEOUT) {
            throw IllegalArgumentException("requestTimeout must be > 0 and <= 10 minutes")
        }
        if (maxResponseBytes < 1L) {
            throw IllegalArgumentException("maxResponseBytes must be positive")
        }
        if (maxRetries !in 0..10) {
            throw IllegalArgumentException("maxRetries must be between 0 and 10")
        }
        if (baseDelayMs !in 0L..MAX_BASE_DELAY_MS) {
            throw IllegalArgumentException("baseDelayMs must be between 0 and $MAX_BASE_DELAY_MS")
        }
        if (maxRetryAfterSeconds !in 0L..MAX_RETRY_AFTER_CAP_SECONDS) {
            throw IllegalArgumentException(
                "maxRetryAfterSeconds must be between 0 and $MAX_RETRY_AFTER_CAP_SECONDS"
            )
        }
        if (userAgent.isBlank() || !PaymosSecurity.isPrintableAsciiHeaderValue(userAgent)) {
            throw IllegalArgumentException("userAgent must be non-blank printable ASCII (0x20..0x7E)")
        }
    }

    override fun toString(): String =
        "PaymosClientConfig(baseUrl='$normalizedBaseUrl', connectTimeout=$connectTimeout, " +
            "requestTimeout=$requestTimeout, maxResponseBytes=$maxResponseBytes, maxRetries=$maxRetries)"

    public companion object {
        public const val DEFAULT_MAX_RESPONSE_BYTES: Long = 2L * 1024L * 1024L
        public const val DEFAULT_MAX_RETRY_AFTER_SECONDS: Long = 60L
        public val MAX_TIMEOUT: Duration = Duration.ofMinutes(10)
        public const val MAX_BASE_DELAY_MS: Long = 60_000L
        public const val MAX_RETRY_AFTER_CAP_SECONDS: Long = 3_600L
    }
}

/**
 * Thread-safe, zero-dependency, [AutoCloseable] JVM client for the Paymos Merchant API.
 *
 * Security & resilience invariants:
 * - Uses JDK 17+ `java.net.http.HttpClient` with `Redirect.NEVER` and daemon worker threads.
 * - Signs every request (and every retry attempt) using [PaymosCanonical.signRequest].
 * - Enforces an overflow-safe end-to-end [PaymosClientConfig.requestTimeout] across headers + streaming
 *   body read to mitigate slowloris stalls, and enforces a hard [PaymosClientConfig.maxResponseBytes] cap
 *   (default 2 MiB) across both `Content-Length` and chunked transfers.
 * - Retries safe methods (`GET`, `HEAD`, `OPTIONS`) on transport errors, `5xx`, and `429`;
 *   retries `POST` ONLY on `429`; parses RFC 9110 `Retry-After` strictly (capping retry sleep at
 *   [PaymosClientConfig.maxRetryAfterSeconds] while exposing the uncapped value on [PaymosApiException]).
 */
public class PaymosClient(
    private val config: PaymosClientConfig,
) : AutoCloseable {

    public constructor(
        apiKey: String,
        apiSecret: String,
        baseUrl: String = PaymosSdkInfo.DEFAULT_BASE_URL,
        allowInsecureLocalhost: Boolean = false,
    ) : this(
        PaymosClientConfig(
            apiKey = apiKey,
            apiSecret = apiSecret,
            baseUrl = baseUrl,
            allowInsecureLocalhost = allowInsecureLocalhost,
        ),
    )

    private val closed = AtomicBoolean(false)
    private val activeStreams: MutableSet<InputStream> = ConcurrentHashMap.newKeySet()
    private val httpExecutor: ExecutorService = Executors.newCachedThreadPool(daemonFactory("paymos-kmp-http"))
    private val watchdog: ScheduledThreadPoolExecutor =
        ScheduledThreadPoolExecutor(1, daemonFactory("paymos-kmp-deadline")).apply {
            removeOnCancelPolicy = true
        }

    private val httpClient: HttpClient = HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(config.connectTimeout)
        .executor(httpExecutor)
        .build()

    /** System endpoints (`GET /v1/time`). */
    public val system: SystemResource = SystemResource()

    /** Invoice endpoints (`/v1/invoices`, `/v1/sandbox/invoices/...`). */
    public val invoices: InvoicesResource = InvoicesResource()

    /** Withdrawal endpoints (`/v1/withdrawals`, `/v1/sandbox/withdrawals/...`). */
    public val withdrawals: WithdrawalsResource = WithdrawalsResource()

    /** Refund endpoints (`/v1/refunds`, `/v1/sandbox/refunds/...`). */
    public val refunds: RefundsResource = RefundsResource()

    /** Balance endpoints (`GET /v1/balances`). */
    public val balances: BalancesResource = BalancesResource()

    /** Payment channel endpoints (`/v1/payment-channels`, `/v1/sandbox/payment-channels/...`). */
    public val paymentChannels: PaymentChannelsResource = PaymentChannelsResource()

    /** Payment channel deposit feed endpoints (`/v1/payment-channel-deposits`). */
    public val paymentChannelDeposits: PaymentChannelDepositsResource = PaymentChannelDepositsResource()

    /** Executes a signed Merchant API request and returns the parsed [JsonValue]. */
    public fun execute(route: PaymosRoute, payload: JsonValue? = null): JsonValue {
        if (closed.get()) {
            throw IllegalStateException("PaymosClient has been closed")
        }
        val method = PaymosCanonical.validateRoute(route.method, route.path, route.query)
        val bodyBytes = if (payload == null) {
            ByteArray(0)
        } else {
            PaymosCrypto.encodeUtf8Strict(PaymosJson.stringify(payload))
        }
        val targetUri = URI.create("${config.normalizedBaseUrl}${route.path}${route.query}")
        val maxJsonBytes = config.maxResponseBytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

        var attempt = 0
        while (true) {
            if (closed.get()) {
                throw IllegalStateException("PaymosClient has been closed")
            }
            val timestamp = config.clock.instant().epochSecond
            val signed = PaymosCanonical.signRequest(
                apiKey = config.apiKey,
                apiSecret = config.secret,
                method = method,
                path = route.path,
                query = route.query,
                bodyBytes = bodyBytes,
                timestamp = timestamp,
            )

            val response = try {
                sendOnce(method, targetUri, signed, bodyBytes)
            } catch (ex: TransportException) {
                if (attempt < config.maxRetries && ex.retryable && method in SAFE_METHODS) {
                    sleepQuietly(backoffDelayMs(attempt))
                    attempt++
                    continue
                }
                throw ex
            }

            val status = response.status
            if (attempt < config.maxRetries && shouldRetryStatus(method, status)) {
                val delayMs = retryDelayMs(response.retryAfterHeader, attempt)
                sleepQuietly(delayMs)
                attempt++
                continue
            }

            if (status !in 200..299) {
                val uncappedRetryAfterSec = parseRetryAfterSecondsUncapped(response.retryAfterHeader)
                throw PaymosApiException.fromResponse(
                    statusCode = status,
                    responseBody = response.bodyText,
                    retryAfterSeconds = uncappedRetryAfterSec,
                    maxInputBytes = maxJsonBytes,
                )
            }

            if (response.bodyText.isEmpty()) {
                throw PaymosException("Paymos API returned an empty success response")
            }

            return PaymosJson.parse(response.bodyText, maxInputBytes = maxJsonBytes)
        }
    }

    private fun executeObject(route: PaymosRoute, payload: JsonValue? = null): JsonObject {
        val value = execute(route, payload)
        return value as? JsonObject
            ?: throw JsonParseException("Expected JSON object response from ${route.method} ${route.path}")
    }

    private fun executeArray(route: PaymosRoute, payload: JsonValue? = null): JsonArray {
        val value = execute(route, payload)
        return value as? JsonArray
            ?: throw JsonParseException("Expected JSON array response from ${route.method} ${route.path}")
    }

    private fun sendOnce(
        method: String,
        uri: URI,
        signed: SignedRequestHeaders,
        bodyBytes: ByteArray,
    ): RawHttpResponse {
        val requestBuilder = HttpRequest.newBuilder(uri)
            .timeout(config.requestTimeout)
            .header(PaymosCanonical.AUTHORIZATION_HEADER, signed.authorization)
            .header(PaymosCanonical.TIMESTAMP_HEADER, signed.timestamp)
            .header("Accept", "application/json")
            .header("User-Agent", config.userAgent)

        if (bodyBytes.isNotEmpty()) {
            requestBuilder.header("Content-Type", "application/json")
        }

        val publisher = if (bodyBytes.isEmpty()) {
            HttpRequest.BodyPublishers.noBody()
        } else {
            HttpRequest.BodyPublishers.ofByteArray(bodyBytes)
        }
        requestBuilder.method(method, publisher)

        val deadlineNanos = System.nanoTime() + config.requestTimeout.toNanos()
        val pending = httpClient.sendAsync(requestBuilder.build(), HttpResponse.BodyHandlers.ofInputStream())

        val response: HttpResponse<InputStream> = try {
            val remainingNanos = (deadlineNanos - System.nanoTime()).coerceAtLeast(1L)
            pending.get(remainingNanos, TimeUnit.NANOSECONDS)
        } catch (ex: TimeoutException) {
            pending.cancel(true)
            throw TransportException(
                "Paymos HTTP request timed out after ${config.requestTimeout.toMillis()}ms",
                ex,
                retryable = true,
            )
        } catch (ex: InterruptedException) {
            pending.cancel(true)
            Thread.currentThread().interrupt()
            throw TransportException("Paymos HTTP request interrupted", ex, retryable = false)
        } catch (ex: ExecutionException) {
            val cause = ex.cause ?: ex
            throw TransportException(
                "Paymos HTTP request failed: ${cause.javaClass.simpleName}",
                cause,
                retryable = true,
            )
        }

        val retryAfterHeader = response.headers().firstValue("Retry-After").orElse(null)
        val bodyStream = response.body()

        val contentLengthValues = response.headers().allValues("Content-Length")
        if (contentLengthValues.isNotEmpty()) {
            var parsedLength: Long? = null
            for (rawHeader in contentLengthValues) {
                val trimmed = rawHeader.trim()
                val value = parseStrictContentLength(trimmed)
                if (value == null || (parsedLength != null && parsedLength != value)) {
                    closeQuietly(bodyStream)
                    pending.cancel(true)
                    throw TransportException(
                        "Paymos HTTP response supplied an invalid Content-Length header",
                        retryable = false,
                    )
                }
                parsedLength = value
            }
            if (parsedLength != null && parsedLength > config.maxResponseBytes) {
                closeQuietly(bodyStream)
                pending.cancel(true)
                throw TransportException(
                    "Paymos HTTP response exceeds maximum allowed size of ${config.maxResponseBytes} bytes",
                    retryable = false,
                )
            }
        }

        val bodyBytesRead = readBoundedWithDeadline(bodyStream, deadlineNanos)
        val bodyText = String(bodyBytesRead, StandardCharsets.UTF_8)
        return RawHttpResponse(
            status = response.statusCode(),
            bodyText = bodyText,
            retryAfterHeader = retryAfterHeader,
        )
    }

    private fun readBoundedWithDeadline(stream: InputStream, deadlineNanos: Long): ByteArray {
        val timedOut = AtomicBoolean(false)
        var timeoutFuture: ScheduledFuture<*>? = null
        activeStreams.add(stream)
        try {
            stream.use { input ->
                if (closed.get()) {
                    throw IllegalStateException("PaymosClient has been closed")
                }
                val remainingNanos = deadlineNanos - System.nanoTime()
                if (remainingNanos <= 0L) {
                    throw TransportException(
                        "Paymos HTTP request deadline exceeded before body read",
                        retryable = true,
                    )
                }
                timeoutFuture = try {
                    watchdog.schedule(
                        {
                            timedOut.set(true)
                            closeQuietly(input)
                        },
                        remainingNanos,
                        TimeUnit.NANOSECONDS,
                    )
                } catch (ex: RejectedExecutionException) {
                    throw IllegalStateException("PaymosClient has been closed", ex)
                }

                val out = ByteArrayOutputStream()
                val buf = ByteArray(READ_BUFFER_SIZE)
                var total = 0L
                while (true) {
                    if (deadlineNanos - System.nanoTime() <= 0L) {
                        timedOut.set(true)
                        throw TransportException(
                            "Paymos HTTP response body deadline exceeded",
                            retryable = true,
                        )
                    }
                    val n = input.read(buf)
                    if (n == -1) break
                    total += n.toLong()
                    if (total > config.maxResponseBytes) {
                        throw TransportException(
                            "Paymos HTTP response exceeds maximum allowed size of ${config.maxResponseBytes} bytes",
                            retryable = false,
                        )
                    }
                    out.write(buf, 0, n)
                }
                return out.toByteArray()
            }
        } catch (ex: TransportException) {
            throw ex
        } catch (ex: IllegalStateException) {
            throw ex
        } catch (ex: IOException) {
            if (closed.get()) {
                throw IllegalStateException("PaymosClient has been closed", ex)
            }
            if (timedOut.get()) {
                throw TransportException(
                    "Paymos HTTP response body deadline exceeded after ${config.requestTimeout.toMillis()}ms",
                    ex,
                    retryable = true,
                )
            }
            throw TransportException("Paymos HTTP response read failed", ex, retryable = true)
        } finally {
            timeoutFuture?.cancel(false)
            activeStreams.remove(stream)
        }
    }

    private fun parseStrictContentLength(trimmed: String): Long? {
        if (trimmed.isEmpty()) return null
        for (c in trimmed) {
            if (c !in '0'..'9') return null
        }
        return trimmed.toLongOrNull()
    }

    private fun shouldRetryStatus(method: String, status: Int): Boolean = when {
        status == 429 -> method in RETRY_429_METHODS
        status in 500..599 -> method in SAFE_METHODS
        else -> false
    }

    private fun retryDelayMs(retryAfterHeader: String?, attempt: Int): Long {
        val uncappedSec = parseRetryAfterSecondsUncapped(retryAfterHeader)
        if (uncappedSec != null) {
            val cappedSec = uncappedSec.coerceIn(0L, config.maxRetryAfterSeconds)
            return cappedSec * 1000L
        }
        return backoffDelayMs(attempt)
    }

    private fun parseRetryAfterSecondsUncapped(header: String?): Long? {
        if (header.isNullOrBlank()) return null
        val trimmed = header.trim()
        var allDigits = trimmed.isNotEmpty()
        for (c in trimmed) {
            if (c !in '0'..'9') {
                allDigits = false
                break
            }
        }
        if (allDigits) {
            return trimmed.toLongOrNull() ?: Long.MAX_VALUE
        }
        return try {
            val target = ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant()
            val diffMillis = Duration.between(config.clock.instant(), target).toMillis()
            if (diffMillis <= 0L) {
                0L
            } else if (diffMillis > Long.MAX_VALUE - 999L) {
                Long.MAX_VALUE / 1000L
            } else {
                (diffMillis + 999L) / 1000L
            }
        } catch (_: DateTimeParseException) {
            null
        } catch (_: ArithmeticException) {
            Long.MAX_VALUE
        }
    }

    private fun backoffDelayMs(attempt: Int): Long {
        val shift = attempt.coerceIn(0, 30)
        val raw = config.baseDelayMs * (1L shl shift)
        val maxMs = config.maxRetryAfterSeconds * 1000L
        return if (maxMs > 0L) raw.coerceAtMost(maxMs) else raw
    }

    private fun sleepQuietly(delayMs: Long) {
        if (delayMs <= 0L) return
        try {
            config.sleeper(delayMs)
        } catch (ex: InterruptedException) {
            Thread.currentThread().interrupt()
            throw TransportException("Paymos retry sleep interrupted", ex, retryable = false)
        }
    }

    private fun closeQuietly(stream: InputStream) {
        try {
            stream.close()
        } catch (_: IOException) {
            // Best-effort abort.
        }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            watchdog.shutdownNow()
            for (stream in activeStreams) {
                closeQuietly(stream)
            }
            activeStreams.clear()
            try {
                // Close java.net.http.HttpClient cleanly on JDK 21+ while remaining JDK 17 bytecode compatible.
                (httpClient as Any as? AutoCloseable)?.close()
            } catch (_: Exception) {
                // Best-effort close.
            }
            httpExecutor.shutdownNow()
        }
    }

    override fun toString(): String =
        "PaymosClient(baseUrl='${config.normalizedBaseUrl}', closed=${closed.get()})"

    /** Merchant API system endpoints. */
    public inner class SystemResource {
        /** `GET /v1/time` — returns authenticated Paymos server time (`server_time`). */
        public fun time(): JsonObject = executeObject(PaymosRoutes.systemTime())
    }

    /** Merchant API invoice endpoints. */
    public inner class InvoicesResource {
        /** `POST /v1/invoices` — creates an invoice from a validated [CreateInvoiceRequest]. */
        public fun create(request: CreateInvoiceRequest): JsonObject =
            executeObject(PaymosRoutes.createInvoice(), request.toJsonObject())

        /** `POST /v1/invoices` — creates an invoice from a raw [JsonObject]. */
        public fun create(payload: JsonObject): JsonObject =
            executeObject(PaymosRoutes.createInvoice(), payload)

        /** `GET /v1/invoices/{id}` — retrieves a single invoice by ID. */
        public fun get(id: String): JsonObject =
            executeObject(PaymosRoutes.getInvoice(id))

        /** `GET /v1/invoices` — lists one cursor page of invoices. */
        public fun list(options: InvoiceListOptions = InvoiceListOptions()): JsonObject =
            executeObject(PaymosRoutes.listInvoices(options))

        /** Cursor-paginates invoices with `maxPages` cap and repeated-cursor protection. */
        public fun iterate(
            options: InvoiceListOptions = InvoiceListOptions(),
            maxPages: Int = PaymosSdkInfo.DEFAULT_MAX_PAGES,
        ): Sequence<JsonValue> = PaymosPagination.iteratePages(options.cursor, maxPages) { nextCursor ->
            list(options.withCursor(nextCursor))
        }

        /** `POST /v1/invoices/{id}/cancel` — cancels an invoice with a required non-blank audit [reason] (1..500 chars). */
        public fun cancel(id: String, reason: String): JsonObject =
            executeObject(PaymosRoutes.cancelInvoice(id), PaymosRoutes.cancelPayload(reason))

        /** `POST /v1/invoices/{id}/confirm-payment` — selects settlement currency and network. */
        public fun confirmPayment(id: String, currency: String, network: String): JsonObject =
            executeObject(
                PaymosRoutes.confirmInvoicePayment(id),
                PaymosRoutes.confirmPaymentPayload(currency, network),
            )

        /** `POST /v1/sandbox/invoices/{id}/simulate-payment` — simulates a sandbox invoice stage. */
        public fun simulatePayment(id: String, stage: String): JsonObject =
            executeObject(
                PaymosRoutes.simulateInvoicePayment(id),
                PaymosRoutes.invoiceSimulatePayload(stage),
            )
    }

    /** Merchant API withdrawal endpoints (require Payout key `rk_*`). */
    public inner class WithdrawalsResource {
        /** `POST /v1/withdrawals` — creates a withdrawal. */
        public fun create(payload: JsonObject): JsonObject =
            executeObject(PaymosRoutes.createWithdrawal(), payload)

        /** `GET /v1/withdrawals/{id}` — retrieves a withdrawal by ID. */
        public fun get(id: String): JsonObject =
            executeObject(PaymosRoutes.getWithdrawal(id))

        /** `GET /v1/withdrawals` — lists one cursor page of withdrawals. */
        public fun list(options: WithdrawalListOptions = WithdrawalListOptions()): JsonObject =
            executeObject(PaymosRoutes.listWithdrawals(options))

        /** Cursor-paginates withdrawals with `maxPages` cap and repeated-cursor protection. */
        public fun iterate(
            options: WithdrawalListOptions = WithdrawalListOptions(),
            maxPages: Int = PaymosSdkInfo.DEFAULT_MAX_PAGES,
        ): Sequence<JsonValue> = PaymosPagination.iteratePages(options.cursor, maxPages) { nextCursor ->
            list(options.withCursor(nextCursor))
        }

        /** `POST /v1/withdrawals/{id}/cancel` — cancels a pending withdrawal with a required non-blank audit [reason] (1..500 chars). */
        public fun cancel(id: String, reason: String): JsonObject =
            executeObject(PaymosRoutes.cancelWithdrawal(id), PaymosRoutes.cancelPayload(reason))

        /** `POST /v1/sandbox/withdrawals/{id}/simulate-completion` — simulates completion in sandbox. */
        public fun simulateCompletion(id: String): JsonObject =
            executeObject(PaymosRoutes.simulateWithdrawalCompletion(id), null)
    }

    /** Merchant API refund endpoints (require Payment key `pk_*`). */
    public inner class RefundsResource {
        /** `POST /v1/refunds` — creates a server-calculated refund. */
        public fun create(request: CreateRefundRequest): JsonObject =
            executeObject(PaymosRoutes.createRefund(), PaymosRoutes.validateRefundCreatePayload(request.toJsonObject()))

        /** `POST /v1/refunds` — creates a server-calculated refund (`mode` in `full`/`overpayment`). */
        public fun create(invoiceId: String, mode: String, externalOrderId: String): JsonObject =
            create(CreateRefundRequest(invoiceId = invoiceId, mode = mode, externalOrderId = externalOrderId))

        /**
         * `POST /v1/refunds` — validates [payload] via [PaymosRoutes.validateRefundCreatePayload]
         * (rejecting forbidden fields `amount`, `currency`, `network`, `destination_address`, `address`, `parts`
         * case-insensitively) and creates a refund.
         */
        public fun create(payload: JsonObject): JsonObject =
            executeObject(PaymosRoutes.createRefund(), PaymosRoutes.validateRefundCreatePayload(payload))

        /** `GET /v1/refunds` — lists one cursor page of refunds. */
        public fun list(options: RefundListOptions = RefundListOptions()): JsonObject =
            executeObject(PaymosRoutes.listRefunds(options))

        /** Cursor-paginates refunds with `maxPages` cap and repeated-cursor protection. */
        public fun iterate(
            options: RefundListOptions = RefundListOptions(),
            maxPages: Int = PaymosSdkInfo.DEFAULT_MAX_PAGES,
        ): Sequence<JsonValue> = PaymosPagination.iteratePages(options.cursor, maxPages) { nextCursor ->
            list(options.withCursor(nextCursor))
        }

        /** `GET /v1/refunds/{id}` — retrieves a refund by its withdrawal ID. */
        public fun get(id: String): JsonObject =
            executeObject(PaymosRoutes.getRefund(id))

        /** `POST /v1/sandbox/refunds/{id}/simulate` — simulates a terminal sandbox refund status. */
        public fun simulate(id: String, status: String): JsonObject =
            executeObject(PaymosRoutes.simulateRefund(id), PaymosRoutes.refundSimulatePayload(status))
    }

    /** Merchant API balance endpoints (require Payout key `rk_*`). */
    public inner class BalancesResource {
        /** `GET /v1/balances` — lists merchant balances grouped by asset. */
        public fun get(): JsonArray = executeArray(PaymosRoutes.getBalances())
    }

    /** Merchant API payment channel endpoints (require Payment key `pk_*`). */
    public inner class PaymentChannelsResource {
        /** `POST /v1/payment-channels` — creates or retrieves an idempotent payment channel. */
        public fun create(payload: JsonObject): JsonObject =
            executeObject(PaymosRoutes.createPaymentChannel(), payload)

        /** `GET /v1/payment-channels/{id}` — retrieves a payment channel by ID. */
        public fun get(id: String): JsonObject =
            executeObject(PaymosRoutes.getPaymentChannel(id))

        /** `GET /v1/payment-channels` — lists one cursor page of payment channels. */
        public fun list(options: PaymentChannelListOptions = PaymentChannelListOptions()): JsonObject =
            executeObject(PaymosRoutes.listPaymentChannels(options))

        /** Cursor-paginates payment channels with `maxPages` cap and repeated-cursor protection. */
        public fun iterate(
            options: PaymentChannelListOptions = PaymentChannelListOptions(),
            maxPages: Int = PaymosSdkInfo.DEFAULT_MAX_PAGES,
        ): Sequence<JsonValue> = PaymosPagination.iteratePages(options.cursor, maxPages) { nextCursor ->
            list(options.withCursor(nextCursor))
        }

        /** `POST /v1/payment-channels/{id}/block` — blocks a payment channel. */
        public fun block(id: String): JsonObject =
            executeObject(PaymosRoutes.blockPaymentChannel(id), null)

        /** `POST /v1/payment-channels/{id}/unblock` — unblocks a payment channel. */
        public fun unblock(id: String): JsonObject =
            executeObject(PaymosRoutes.unblockPaymentChannel(id), null)

        /** `POST /v1/sandbox/payment-channels/{id}/simulate-deposit` — simulates a sandbox deposit. */
        public fun simulateDeposit(id: String, payload: JsonObject): JsonObject =
            executeObject(PaymosRoutes.simulatePaymentChannelDeposit(id), payload)
    }

    /** Merchant API payment channel deposit feed endpoints (require Payment key `pk_*`). */
    public inner class PaymentChannelDepositsResource {
        /** `GET /v1/payment-channel-deposits` — reads one cursor page of the confirmed-deposit feed. */
        public fun list(options: PaymentChannelDepositListOptions = PaymentChannelDepositListOptions()): JsonObject =
            executeObject(PaymosRoutes.listPaymentChannelDeposits(options))

        /** Alias for [list] matching forward-only deposit feed semantics. */
        public fun read(options: PaymentChannelDepositListOptions = PaymentChannelDepositListOptions()): JsonObject =
            list(options)

        /** `GET /v1/payment-channel-deposits/{id}` — retrieves a single payment channel deposit. */
        public fun get(id: String): JsonObject =
            executeObject(PaymosRoutes.getPaymentChannelDeposit(id))
    }

    private data class RawHttpResponse(
        val status: Int,
        val bodyText: String,
        val retryAfterHeader: String?,
    )

    private companion object {
        private const val READ_BUFFER_SIZE: Int = 8192
        private val SAFE_METHODS: Set<String> = setOf("GET", "HEAD", "OPTIONS")
        private val RETRY_429_METHODS: Set<String> = setOf("GET", "HEAD", "OPTIONS", "POST")

        private fun daemonFactory(prefix: String): ThreadFactory {
            val counter = AtomicInteger(1)
            return ThreadFactory { runnable ->
                Thread(runnable, "$prefix-${counter.getAndIncrement()}").apply {
                    isDaemon = true
                }
            }
        }
    }
}
