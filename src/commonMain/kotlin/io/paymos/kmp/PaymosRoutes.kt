package io.paymos.kmp

/** SDK version and canonical API defaults. */
public object PaymosSdkInfo {
    public const val VERSION: String = "1.0.0"
    public const val USER_AGENT: String = "paymos-kmp/1.0.0"
    public const val DEFAULT_BASE_URL: String = "https://api.paymos.io"
    public const val DEFAULT_MAX_RETRIES: Int = 2
    public const val DEFAULT_BASE_DELAY_MS: Long = 150L
    public const val DEFAULT_MAX_PAGES: Int = 100
}

/** A canonical Paymos Merchant API route (`method`, `path`, optional canonical `query`). */
public data class PaymosRoute(
    public val method: String,
    public val path: String,
    public val query: String = "",
)

/** One product line item for `POST /v1/invoices` (`products[]`). */
public data class InvoiceProductItem(
    public val title: String,
    public val quantity: Int,
    public val unitAmount: String,
    public val description: String? = null,
) {
    init {
        if (title.isBlank()) {
            throw IllegalArgumentException("products[].title is required")
        }
        if (quantity < 1) {
            throw IllegalArgumentException("products[].quantity must be at least 1")
        }
        if (unitAmount.isBlank()) {
            throw IllegalArgumentException("products[].unit_amount is required")
        }
    }

    /** Serializes to the wire JSON object, omitting `description` when null. */
    public fun toJsonObject(): JsonObject = jsonObject {
        put("title", title)
        putIfNotNull("description", description)
        put("quantity", quantity)
        put("unit_amount", unitAmount)
    }
}

/** Validated payload for `POST /v1/invoices`. */
public data class CreateInvoiceRequest(
    public val projectId: String,
    public val amount: String,
    public val currency: String,
    public val externalOrderId: String? = null,
    public val products: List<InvoiceProductItem>? = null,
    public val includeNullProducts: Boolean = false,
    public val extraFields: Map<String, JsonValue> = emptyMap(),
) {
    init {
        if (projectId.isBlank()) throw IllegalArgumentException("project_id is required")
        if (amount.isBlank()) throw IllegalArgumentException("amount is required")
        if (currency.isBlank()) throw IllegalArgumentException("currency is required")
        if (products != null && (products.isEmpty() || products.size > 50)) {
            throw IllegalArgumentException("products must contain between 1 and 50 items")
        }
    }

    public fun toJsonObject(): JsonObject = jsonObject {
        put("project_id", projectId)
        put("amount", amount)
        put("currency", currency)
        putIfNotNull("external_order_id", externalOrderId)
        if (products != null) {
            put("products", JsonArray(products.map { it.toJsonObject() }))
        } else if (includeNullProducts) {
            putNull("products")
        }
        for ((k, v) in extraFields) {
            put(k, v)
        }
    }
}

/** Validated payload for `POST /v1/refunds`. */
public data class CreateRefundRequest(
    public val invoiceId: String,
    public val mode: String,
    public val externalOrderId: String,
) {
    init {
        if (invoiceId.isBlank()) throw IllegalArgumentException("invoice_id is required")
        if (mode !in PaymosRoutes.REFUND_MODES) {
            throw IllegalArgumentException("mode must be one of ${PaymosRoutes.REFUND_MODES}")
        }
        if (externalOrderId.isBlank()) throw IllegalArgumentException("external_order_id is required")
    }

    public fun toJsonObject(): JsonObject = jsonObject {
        put("invoice_id", invoiceId)
        put("mode", mode)
        put("external_order_id", externalOrderId)
    }
}

/** Validated filter options for `GET /v1/invoices`. */
public data class InvoiceListOptions(
    public val limit: Int? = null,
    public val cursor: String? = null,
    public val statuses: List<String>? = null,
    public val externalOrderId: String? = null,
    public val projectId: String? = null,
    public val createdFrom: Long? = null,
    public val createdTo: Long? = null,
) {
    init {
        validateLimit(limit)
        validateOptionalNonBlank(cursor, "cursor")
        validateOptionalStatuses(statuses)
        validateOptionalNonBlank(externalOrderId, "external_order_id")
        validateOptionalNonBlank(projectId, "project_id")
        validateEpochRange(createdFrom, createdTo)
    }

    public fun withCursor(nextCursor: String?): InvoiceListOptions = copy(cursor = nextCursor)

    public fun toCanonicalQuery(): String = PaymosCanonical.canonicalQuery(buildQueryPairs {
        addIfNotNull("limit", limit?.toString())
        addIfNotNull("cursor", cursor)
        statuses?.forEach { add("status", it) }
        addIfNotNull("external_order_id", externalOrderId)
        addIfNotNull("project_id", projectId)
        addIfNotNull("created_from", createdFrom?.toString())
        addIfNotNull("created_to", createdTo?.toString())
    })
}

/** Validated filter options for `GET /v1/withdrawals`. */
public data class WithdrawalListOptions(
    public val limit: Int? = null,
    public val cursor: String? = null,
    public val statuses: List<String>? = null,
    public val externalOrderId: String? = null,
    public val createdFrom: Long? = null,
    public val createdTo: Long? = null,
) {
    init {
        validateLimit(limit)
        validateOptionalNonBlank(cursor, "cursor")
        validateOptionalStatuses(statuses)
        validateOptionalNonBlank(externalOrderId, "external_order_id")
        validateEpochRange(createdFrom, createdTo)
    }

    public fun withCursor(nextCursor: String?): WithdrawalListOptions = copy(cursor = nextCursor)

    public fun toCanonicalQuery(): String = PaymosCanonical.canonicalQuery(buildQueryPairs {
        addIfNotNull("limit", limit?.toString())
        addIfNotNull("cursor", cursor)
        statuses?.forEach { add("status", it) }
        addIfNotNull("external_order_id", externalOrderId)
        addIfNotNull("created_from", createdFrom?.toString())
        addIfNotNull("created_to", createdTo?.toString())
    })
}

/** Validated filter options for `GET /v1/refunds` (period bounds use RFC 3339 strings). */
public data class RefundListOptions(
    public val limit: Int? = null,
    public val cursor: String? = null,
    public val invoiceId: String? = null,
    public val statuses: List<String>? = null,
    public val createdFrom: String? = null,
    public val createdTo: String? = null,
) {
    init {
        validateLimit(limit)
        validateOptionalNonBlank(cursor, "cursor")
        validateOptionalNonBlank(invoiceId, "invoice_id")
        validateOptionalStatuses(statuses)
        validateOptionalNonBlank(createdFrom, "created_from")
        validateOptionalNonBlank(createdTo, "created_to")
    }

    public fun withCursor(nextCursor: String?): RefundListOptions = copy(cursor = nextCursor)

    public fun toCanonicalQuery(): String = PaymosCanonical.canonicalQuery(buildQueryPairs {
        addIfNotNull("limit", limit?.toString())
        addIfNotNull("cursor", cursor)
        addIfNotNull("invoice_id", invoiceId)
        statuses?.forEach { add("status", it) }
        addIfNotNull("created_from", createdFrom)
        addIfNotNull("created_to", createdTo)
    })
}

/** Validated filter options for `GET /v1/payment-channels`. */
public data class PaymentChannelListOptions(
    public val limit: Int? = null,
    public val cursor: String? = null,
    public val statuses: List<String>? = null,
    public val externalId: String? = null,
    public val projectId: String? = null,
) {
    init {
        validateLimit(limit)
        validateOptionalNonBlank(cursor, "cursor")
        validateOptionalStatuses(statuses)
        validateOptionalNonBlank(externalId, "external_id")
        validateOptionalNonBlank(projectId, "project_id")
    }

    public fun withCursor(nextCursor: String?): PaymentChannelListOptions = copy(cursor = nextCursor)

    public fun toCanonicalQuery(): String = PaymosCanonical.canonicalQuery(buildQueryPairs {
        addIfNotNull("limit", limit?.toString())
        addIfNotNull("cursor", cursor)
        statuses?.forEach { add("status", it) }
        addIfNotNull("external_id", externalId)
        addIfNotNull("project_id", projectId)
    })
}

/** Validated filter options for `GET /v1/payment-channel-deposits`. */
public data class PaymentChannelDepositListOptions(
    public val limit: Int? = null,
    public val cursor: String? = null,
    public val projectId: String? = null,
    public val paymentChannelId: String? = null,
    public val confirmedFrom: Long? = null,
) {
    init {
        validateLimit(limit)
        validateOptionalNonBlank(cursor, "cursor")
        validateOptionalNonBlank(projectId, "project_id")
        validateOptionalNonBlank(paymentChannelId, "payment_channel_id")
        if (confirmedFrom != null && confirmedFrom < 0L) {
            throw IllegalArgumentException("confirmed_from cannot be negative")
        }
    }

    public fun withCursor(nextCursor: String?): PaymentChannelDepositListOptions = copy(cursor = nextCursor)

    public fun toCanonicalQuery(): String = PaymosCanonical.canonicalQuery(buildQueryPairs {
        addIfNotNull("limit", limit?.toString())
        addIfNotNull("cursor", cursor)
        addIfNotNull("project_id", projectId)
        addIfNotNull("payment_channel_id", paymentChannelId)
        addIfNotNull("confirmed_from", confirmedFrom?.toString())
    })
}

/**
 * Canonical Paymos Merchant API route builders and request payload validators
 * matching all resources and constraints in `plugins/sdk-conformance/contract.json`.
 */
public object PaymosRoutes {
    public val REFUND_MODES: Set<String> = setOf("full", "overpayment")
    public val REFUND_FORBIDDEN_FIELDS: Set<String> = setOf(
        "amount",
        "currency",
        "network",
        "destination_address",
        "address",
        "parts",
    )
    public val REFUND_SIMULATE_STATUSES: Set<String> = setOf("completed", "failed", "cancelled")
    public val INVOICE_SIMULATE_STAGES: Set<String> = setOf("paid", "overpaid", "underpay", "cancel", "paid_late")

    // System
    public fun systemTime(): PaymosRoute = PaymosRoute("GET", "/v1/time")

    // Invoices
    public fun createInvoice(): PaymosRoute = PaymosRoute("POST", "/v1/invoices")
    public fun getInvoice(id: String): PaymosRoute =
        PaymosRoute("GET", "/v1/invoices/${encodeId(id, "invoiceId")}")
    public fun listInvoices(options: InvoiceListOptions = InvoiceListOptions()): PaymosRoute =
        PaymosRoute("GET", "/v1/invoices", options.toCanonicalQuery())
    public fun cancelInvoice(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/invoices/${encodeId(id, "invoiceId")}/cancel")
    public fun confirmInvoicePayment(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/invoices/${encodeId(id, "invoiceId")}/confirm-payment")
    public fun simulateInvoicePayment(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/sandbox/invoices/${encodeId(id, "invoiceId")}/simulate-payment")

    // Withdrawals
    public fun createWithdrawal(): PaymosRoute = PaymosRoute("POST", "/v1/withdrawals")
    public fun getWithdrawal(id: String): PaymosRoute =
        PaymosRoute("GET", "/v1/withdrawals/${encodeId(id, "withdrawalId")}")
    public fun listWithdrawals(options: WithdrawalListOptions = WithdrawalListOptions()): PaymosRoute =
        PaymosRoute("GET", "/v1/withdrawals", options.toCanonicalQuery())
    public fun cancelWithdrawal(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/withdrawals/${encodeId(id, "withdrawalId")}/cancel")
    public fun simulateWithdrawalCompletion(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/sandbox/withdrawals/${encodeId(id, "withdrawalId")}/simulate-completion")

    // Refunds
    public fun createRefund(): PaymosRoute = PaymosRoute("POST", "/v1/refunds")
    public fun listRefunds(options: RefundListOptions = RefundListOptions()): PaymosRoute =
        PaymosRoute("GET", "/v1/refunds", options.toCanonicalQuery())
    public fun getRefund(id: String): PaymosRoute =
        PaymosRoute("GET", "/v1/refunds/${encodeId(id, "refundId")}")
    public fun simulateRefund(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/sandbox/refunds/${encodeId(id, "refundId")}/simulate")

    // Balances
    public fun getBalances(): PaymosRoute = PaymosRoute("GET", "/v1/balances")

    // Payment Channels
    public fun createPaymentChannel(): PaymosRoute = PaymosRoute("POST", "/v1/payment-channels")
    public fun getPaymentChannel(id: String): PaymosRoute =
        PaymosRoute("GET", "/v1/payment-channels/${encodeId(id, "paymentChannelId")}")
    public fun listPaymentChannels(options: PaymentChannelListOptions = PaymentChannelListOptions()): PaymosRoute =
        PaymosRoute("GET", "/v1/payment-channels", options.toCanonicalQuery())
    public fun blockPaymentChannel(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/payment-channels/${encodeId(id, "paymentChannelId")}/block")
    public fun unblockPaymentChannel(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/payment-channels/${encodeId(id, "paymentChannelId")}/unblock")
    public fun simulatePaymentChannelDeposit(id: String): PaymosRoute =
        PaymosRoute("POST", "/v1/sandbox/payment-channels/${encodeId(id, "paymentChannelId")}/simulate-deposit")

    // Payment Channel Deposits
    public fun listPaymentChannelDeposits(
        options: PaymentChannelDepositListOptions = PaymentChannelDepositListOptions(),
    ): PaymosRoute = PaymosRoute("GET", "/v1/payment-channel-deposits", options.toCanonicalQuery())
    public fun getPaymentChannelDeposit(id: String): PaymosRoute =
        PaymosRoute("GET", "/v1/payment-channel-deposits/${encodeId(id, "depositId")}")

    /**
     * Validates a `POST /v1/refunds` JSON payload.
     *
     * Enforces required non-blank `invoice_id`, `mode` in `{"full", "overpayment"}`,
     * required non-blank `external_order_id`, and rejects server-calculated/forbidden fields
     * case-insensitively: `amount`, `currency`, `network`, `destination_address`, `address`, `parts`.
     */
    public fun validateRefundCreatePayload(payload: JsonObject): JsonObject {
        for (key in payload.fields.keys) {
            if (PaymosSecurity.asciiLowercase(key) in REFUND_FORBIDDEN_FIELDS) {
                throw IllegalArgumentException(
                    "Field '$key' is forbidden on POST /v1/refunds; refunds are server-calculated"
                )
            }
        }
        val invoiceId = payload.stringOrNull("invoice_id")
        if (invoiceId == null || invoiceId.isBlank()) {
            throw IllegalArgumentException("invoice_id is required on POST /v1/refunds")
        }
        val mode = payload.stringOrNull("mode")
        if (mode == null || mode !in REFUND_MODES) {
            throw IllegalArgumentException("mode must be 'full' or 'overpayment' on POST /v1/refunds")
        }
        val externalOrderId = payload.stringOrNull("external_order_id")
        if (externalOrderId == null || externalOrderId.isBlank()) {
            throw IllegalArgumentException("external_order_id is required on POST /v1/refunds")
        }
        return payload
    }

    /** Builds a validated refund simulation payload (`status` in `completed`/`failed`/`cancelled`). */
    public fun refundSimulatePayload(status: String): JsonObject {
        if (status !in REFUND_SIMULATE_STATUSES) {
            throw IllegalArgumentException("Refund simulation status must be one of $REFUND_SIMULATE_STATUSES")
        }
        return jsonObject { put("status", status) }
    }

    /** Builds a validated invoice payment simulation payload (`stage`). */
    public fun invoiceSimulatePayload(stage: String): JsonObject {
        if (stage !in INVOICE_SIMULATE_STAGES) {
            throw IllegalArgumentException("Invoice simulation stage must be one of $INVOICE_SIMULATE_STAGES")
        }
        return jsonObject { put("stage", stage) }
    }

    /** Builds a validated cancellation payload (`reason` required, 1..500 non-blank characters). */
    public fun cancelPayload(reason: String): JsonObject {
        if (reason.isBlank() || reason.length > 500) {
            throw IllegalArgumentException("Cancellation reason must contain 1 to 500 non-blank characters")
        }
        return jsonObject { put("reason", reason) }
    }

    /** Builds a validated `POST /v1/invoices/{id}/confirm-payment` payload. */
    public fun confirmPaymentPayload(currency: String, network: String): JsonObject {
        if (currency.isBlank()) throw IllegalArgumentException("currency is required")
        if (network.isBlank()) throw IllegalArgumentException("network is required")
        return jsonObject {
            put("currency", currency)
            put("network", network)
        }
    }

    private fun encodeId(id: String, fieldName: String): String {
        val validated = PaymosSecurity.validatePathId(id, fieldName)
        return PaymosCanonical.percentEncodeRfc3986(validated)
    }
}

/** Forward-only cursor pagination helper with `maxPages` cap and strict cursor validation. */
public object PaymosPagination {
    /**
     * Lazily iterates items across cursor-paginated Paymos list endpoints.
     *
     * Reads `"items"` (array) and `"next_cursor"` (null / absent / empty string terminates;
     * non-string or blank string throws [PaginationException]).
     * Throws [PaginationException] if [maxPages] < 1 or if the API returns a previously seen cursor.
     */
    public fun iteratePages(
        initialCursor: String? = null,
        maxPages: Int = PaymosSdkInfo.DEFAULT_MAX_PAGES,
        fetchPage: (cursor: String?) -> JsonObject,
    ): Sequence<JsonValue> {
        if (maxPages < 1) {
            throw PaginationException("maxPages must be at least 1")
        }
        if (initialCursor != null && initialCursor.isNotEmpty() && initialCursor.isBlank()) {
            throw PaginationException("initialCursor cannot be blank whitespace")
        }
        return sequence {
            val seenCursors = HashSet<String>()
            var currentCursor = if (initialCursor.isNullOrEmpty()) null else initialCursor
            if (currentCursor != null) {
                seenCursors.add(currentCursor)
            }

            var fetchedPages = 0
            while (fetchedPages < maxPages) {
                val page = fetchPage(currentCursor)
                fetchedPages++
                val items = page.arrayOrNull("items")
                    ?: throw PaginationException("Paginated response is missing 'items' array")
                for (item in items.elements) {
                    yield(item)
                }

                val nextCursor = when (val rawCursor = page["next_cursor"]) {
                    null, JsonNull -> break
                    is JsonString -> {
                        if (rawCursor.value.isEmpty()) break
                        if (rawCursor.value.isBlank()) {
                            throw PaginationException("Paymos API returned a blank pagination cursor")
                        }
                        rawCursor.value
                    }
                    else -> throw PaginationException("Paymos API returned a non-string 'next_cursor'")
                }
                if (!seenCursors.add(nextCursor)) {
                    throw PaginationException("Paymos API returned a repeated pagination cursor")
                }
                currentCursor = nextCursor
            }
        }
    }
}

private class QueryPairsBuilder {
    val pairs = ArrayList<Pair<String, String>>()
    fun add(key: String, value: String) {
        pairs.add(key to value)
    }
    fun addIfNotNull(key: String, value: String?) {
        if (value != null) pairs.add(key to value)
    }
}

private inline fun buildQueryPairs(block: QueryPairsBuilder.() -> Unit): List<Pair<String, String>> =
    QueryPairsBuilder().apply(block).pairs

private fun validateLimit(limit: Int?) {
    if (limit != null && limit !in 1..100) {
        throw IllegalArgumentException("limit must be between 1 and 100")
    }
}

private fun validateOptionalNonBlank(value: String?, name: String) {
    if (value != null && value.isBlank()) {
        throw IllegalArgumentException("$name cannot be blank")
    }
}

private fun validateOptionalStatuses(statuses: List<String>?) {
    if (statuses == null) return
    if (statuses.isEmpty()) {
        throw IllegalArgumentException("status list cannot be empty")
    }
    val seen = HashSet<String>()
    for (s in statuses) {
        if (s.isBlank()) throw IllegalArgumentException("status entry cannot be blank")
        if (!seen.add(s)) throw IllegalArgumentException("status list must not contain duplicates")
    }
}

private fun validateEpochRange(from: Long?, to: Long?) {
    if (from != null && from < 0L) throw IllegalArgumentException("created_from cannot be negative")
    if (to != null && to < 0L) throw IllegalArgumentException("created_to cannot be negative")
    if (from != null && to != null && from >= to) {
        throw IllegalArgumentException("created_to must be later than created_from")
    }
}
