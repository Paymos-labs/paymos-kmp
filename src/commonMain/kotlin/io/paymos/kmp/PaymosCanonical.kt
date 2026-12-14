package io.paymos.kmp

/**
 * Signed Merchant API authentication headers produced by [PaymosCanonical.signRequest].
 *
 * [toString] redacts [authorization] and [signature] to prevent accidental credential logging.
 */
public data class SignedRequestHeaders(
    public val authorization: String,
    public val timestamp: String,
    public val signature: String,
    public val bodySha256: String,
) {
    /** Returns the wire HTTP authentication headers (`Authorization` and `X-Request-Timestamp`). */
    public fun toHeaderMap(): Map<String, String> = mapOf(
        PaymosCanonical.AUTHORIZATION_HEADER to authorization,
        PaymosCanonical.TIMESTAMP_HEADER to timestamp,
    )

    override fun toString(): String =
        "SignedRequestHeaders(timestamp='$timestamp', authorization='[REDACTED]', " +
            "signature='[REDACTED]', bodySha256='$bodySha256')"
}

/**
 * Canonical RFC 3986 encoding, deterministic query serialization, and HMAC-SHA256 request signing
 * matching `plugins/sdk-conformance/contract.json`.
 */
public object PaymosCanonical {
    public const val AUTHORIZATION_HEADER: String = "Authorization"
    public const val TIMESTAMP_HEADER: String = "X-Request-Timestamp"
    public const val AUTH_SCHEME: String = "HMAC-SHA256"

    private const val HEX_UPPER: String = "0123456789ABCDEF"

    /**
     * Percent-encodes [value] according to strict RFC 3986:
     * unreserved bytes `[A-Za-z0-9\-._~]` stay literal; all other UTF-8 bytes encode as uppercase `%XX`.
     * Throws [IllegalArgumentException] if [value] contains lone UTF-16 surrogates.
     */
    public fun percentEncodeRfc3986(value: String): String {
        if (value.isEmpty()) return ""
        val bytes = PaymosCrypto.encodeUtf8Strict(value)
        val sb = StringBuilder(bytes.size)
        for (raw in bytes) {
            val u = raw.toInt() and 0xff
            val isUnreserved = (u in 'A'.code..'Z'.code) ||
                (u in 'a'.code..'z'.code) ||
                (u in '0'.code..'9'.code) ||
                u == '-'.code ||
                u == '.'.code ||
                u == '_'.code ||
                u == '~'.code
            if (isUnreserved) {
                sb.append(u.toChar())
            } else {
                sb.append('%')
                sb.append(HEX_UPPER[u ushr 4])
                sb.append(HEX_UPPER[u and 0x0f])
            }
        }
        return sb.toString()
    }

    /**
     * Builds the canonical query string from [params].
     *
     * Keys are sorted lexicographically, repeated keys have their values sorted lexicographically,
     * keys and values are RFC 3986 percent-encoded, and a non-empty result starts with `?`.
     * Returns `""` when [params] is empty.
     */
    public fun canonicalQuery(params: List<Pair<String, String>>): String {
        if (params.isEmpty()) return ""
        for ((k, _) in params) {
            if (k.isEmpty() || k.isBlank() || PaymosSecurity.hasControlChars(k)) {
                throw IllegalArgumentException("Query parameter key must be non-blank and free of control characters")
            }
        }
        val sorted = params.sortedWith(compareBy({ it.first }, { it.second }))
        val sb = StringBuilder("?")
        for (i in sorted.indices) {
            if (i > 0) sb.append('&')
            val (k, v) = sorted[i]
            sb.append(percentEncodeRfc3986(k))
            sb.append('=')
            sb.append(percentEncodeRfc3986(v))
        }
        return sb.toString()
    }

    /** Builds the canonical query string from a multi-value parameter map. */
    public fun canonicalQuery(params: Map<String, List<String>>): String {
        if (params.isEmpty()) return ""
        val pairs = ArrayList<Pair<String, String>>()
        for ((k, values) in params) {
            for (v in values) {
                pairs.add(k to v)
            }
        }
        return canonicalQuery(pairs)
    }

    /**
     * Builds the exact canonical signing payload string:
     * `"{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{bodyHash}"`
     *
     * When [bodyBytes] is empty, `bodyHash` is the empty string `""` (never `sha256("")`).
     */
    public fun canonicalString(
        method: String,
        path: String,
        query: String = "",
        bodyBytes: ByteArray = ByteArray(0),
        timestamp: String,
    ): String {
        val validatedTs = validateTimestamp(timestamp)
        val upperMethod = validateRoute(method, path, query)
        val bodyHash = if (bodyBytes.isEmpty()) "" else PaymosCrypto.sha256Hex(bodyBytes)
        return "$validatedTs\n$upperMethod\n$path\n$query\n$bodyHash"
    }

    /**
     * Signs a Paymos Merchant API request with HMAC-SHA256.
     *
     * Validates inputs strictly: rejects blank inputs, control chars (C0/C1/NBSP/BOM),
     * non-printable ASCII or colons in [apiKey], non-leading-slash [path], malformed [timestamp],
     * or lone UTF-16 surrogates. Uses empty string `""` for `bodyHash` when [bodyBytes] is empty.
     */
    public fun signRequest(
        apiKey: String,
        apiSecret: String,
        method: String,
        path: String,
        query: String = "",
        bodyBytes: ByteArray = ByteArray(0),
        timestamp: Long,
    ): SignedRequestHeaders {
        if (timestamp < 0L) {
            throw IllegalArgumentException("Request timestamp must be non-negative")
        }
        return signRequest(
            apiKey = apiKey,
            apiSecret = apiSecret,
            method = method,
            path = path,
            query = query,
            bodyBytes = bodyBytes,
            timestamp = timestamp.toString(),
        )
    }

    /** Signs a Paymos Merchant API request with an explicit string Unix timestamp. */
    public fun signRequest(
        apiKey: String,
        apiSecret: String,
        method: String,
        path: String,
        query: String = "",
        bodyBytes: ByteArray = ByteArray(0),
        timestamp: String,
    ): SignedRequestHeaders {
        validateApiKey(apiKey)
        validateApiSecret(apiSecret)
        val validatedTs = validateTimestamp(timestamp)
        val upperMethod = validateRoute(method, path, query)

        val bodyHash = if (bodyBytes.isEmpty()) "" else PaymosCrypto.sha256Hex(bodyBytes)
        val canonical = "$validatedTs\n$upperMethod\n$path\n$query\n$bodyHash"

        val secretBytes = PaymosCrypto.encodeUtf8Strict(apiSecret)
        val canonicalBytes = try {
            PaymosCrypto.encodeUtf8Strict(canonical)
        } catch (ex: Throwable) {
            secretBytes.fill(0)
            throw ex
        }
        val signature = try {
            PaymosCrypto.hmacSha256Base64(secretBytes, canonicalBytes)
        } finally {
            secretBytes.fill(0)
            canonicalBytes.fill(0)
        }

        return SignedRequestHeaders(
            authorization = "$AUTH_SCHEME $apiKey:$signature",
            timestamp = validatedTs,
            signature = signature,
            bodySha256 = bodyHash,
        )
    }

    /** Signs a Paymos Merchant API request with a UTF-8 [body] string (empty string means no body). */
    public fun signRequest(
        apiKey: String,
        apiSecret: String,
        method: String,
        path: String,
        query: String = "",
        body: String,
        timestamp: Long,
    ): SignedRequestHeaders = signRequest(
        apiKey = apiKey,
        apiSecret = apiSecret,
        method = method,
        path = path,
        query = query,
        bodyBytes = if (body.isEmpty()) ByteArray(0) else PaymosCrypto.encodeUtf8Strict(body),
        timestamp = timestamp,
    )

    internal fun validateApiKey(apiKey: String) {
        if (!PaymosSecurity.isPrintableAsciiHeaderToken(apiKey) || apiKey.contains(':')) {
            throw IllegalArgumentException(
                "API key must be non-empty printable ASCII (0x21..0x7E) without ':'"
            )
        }
    }

    internal fun validateApiSecret(apiSecret: String) {
        if (apiSecret.isEmpty() || apiSecret.isBlank()) {
            throw IllegalArgumentException("API secret is required")
        }
        if (PaymosSecurity.hasControlChars(apiSecret)) {
            throw IllegalArgumentException("API secret must not contain control characters")
        }
        // Validate strict UTF-8 encodability up front (rejects lone UTF-16 surrogates).
        val check = PaymosCrypto.encodeUtf8Strict(apiSecret)
        check.fill(0)
    }

    internal fun validateRoute(method: String, path: String, query: String): String {
        val upperMethod = validateMethod(method)
        validatePath(path)
        validateQuery(query)
        return upperMethod
    }

    private fun validateMethod(method: String): String {
        if (method.isEmpty() || method.isBlank() || PaymosSecurity.hasWhitespaceOrControl(method)) {
            throw IllegalArgumentException("HTTP method is required and must not contain whitespace or control characters")
        }
        for (c in method) {
            if (c !in 'A'..'Z' && c !in 'a'..'z') {
                throw IllegalArgumentException("HTTP method must contain ASCII letters only")
            }
        }
        return PaymosSecurity.asciiUppercase(method)
    }

    private fun validatePath(path: String) {
        if (path.isEmpty() || !path.startsWith('/')) {
            throw IllegalArgumentException("Request path must start with '/'")
        }
        if (!PaymosSecurity.isPrintableAsciiHeaderToken(path) || path.contains('?') || path.contains('#')) {
            throw IllegalArgumentException(
                "Request path must be printable ASCII starting with '/' without query or fragment"
            )
        }
    }

    private fun validateQuery(query: String) {
        if (query.isEmpty()) return
        if (!query.startsWith('?')) {
            throw IllegalArgumentException("Non-empty query string must start with '?'")
        }
        if (!PaymosSecurity.isPrintableAsciiHeaderToken(query) || query.contains('#')) {
            throw IllegalArgumentException(
                "Query string must be printable ASCII starting with '?' without fragments"
            )
        }
    }

    private fun validateTimestamp(timestamp: String): String {
        if (timestamp.isEmpty() || timestamp.length > 19) {
            throw IllegalArgumentException("Timestamp must be 1 to 19 ASCII digits")
        }
        if (timestamp.length > 1 && timestamp[0] == '0') {
            throw IllegalArgumentException("Timestamp must not have leading zeros")
        }
        for (c in timestamp) {
            if (c !in '0'..'9') {
                throw IllegalArgumentException("Timestamp must contain ASCII digits only")
            }
        }
        val parsed = timestamp.toLongOrNull()
            ?: throw IllegalArgumentException("Timestamp overflows 64-bit signed integer")
        if (parsed < 0L) {
            throw IllegalArgumentException("Timestamp must be non-negative")
        }
        return timestamp
    }
}
