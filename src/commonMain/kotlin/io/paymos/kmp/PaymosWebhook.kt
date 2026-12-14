package io.paymos.kmp

/** Verified Paymos webhook event envelope parsed strictly via [PaymosJson]. */
public data class WebhookEvent(
    public val eventId: String,
    public val eventType: String,
    public val version: Int,
    public val occurredAt: Long,
    public val data: JsonObject,
    public val rawBody: String,
)

/**
 * Hardened Paymos `X-Webhook-Signature` verifier and event parser.
 *
 * Security invariants enforced on every call:
 * - Never calls `.trim()` on headers or tokens; requires every character in `header` to be strictly
 *   printable ASCII (`0x21..0x7E`).
 * - Bounds header length to 4096 characters, at most 32 comma-separated segments, and at most 32 secrets.
 * - Requires exactly one `t=<1..19 ASCII digits>` segment; rejects duplicate `t=`.
 * - Requires every `v1=` segment to be an exact 64 lowercase hexadecimal string; rejects ANY malformed
 *   `v1=` segment even if another `v1=` segment matches.
 * - Rejects empty secrets, control-character secrets, lone UTF-16 surrogates, and empty/oversized secret lists.
 * - Rejects webhook bodies exceeding [PaymosJson.MAX_INPUT_BYTES] before HMAC computation in [verifyAndParse].
 * - Performs branchless constant-time 32-byte digest comparison across ALL candidate secrets and ALL `v1=` digests
 *   without early-exit side channels.
 * - Performs overflow-safe timestamp tolerance verification (`|now - t| <= toleranceSeconds`).
 */
public object PaymosWebhook {
    public const val SIGNATURE_HEADER: String = "X-Webhook-Signature"
    public const val DEFAULT_TOLERANCE_SECONDS: Long = 300L
    public const val MAX_HEADER_LENGTH: Int = 4096
    public const val MAX_SEGMENTS: Int = 32
    public const val MAX_SECRETS: Int = 32

    private const val SIGNATURE_HEX_LENGTH: Int = 64

    /** Verifies `X-Webhook-Signature` against raw UTF-8 [rawBody] bytes using a single [secret]. */
    public fun verifySignature(
        secret: String,
        header: String,
        rawBody: ByteArray,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ) {
        verifySignature(
            secrets = listOf(secret),
            header = header,
            rawBody = rawBody,
            toleranceSeconds = toleranceSeconds,
            nowEpochSeconds = nowEpochSeconds,
        )
    }

    /** Verifies `X-Webhook-Signature` against raw UTF-8 [rawBody] text using a single [secret]. */
    public fun verifySignature(
        secret: String,
        header: String,
        rawBody: String,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ) {
        verifySignature(
            secrets = listOf(secret),
            header = header,
            rawBody = encodeWebhookBodyStrict(rawBody),
            toleranceSeconds = toleranceSeconds,
            nowEpochSeconds = nowEpochSeconds,
        )
    }

    /**
     * Verifies `X-Webhook-Signature` against raw UTF-8 [rawBody] bytes using one or more [secrets]
     * (for zero-downtime secret rotation). Throws [WebhookVerificationException] on any failure.
     */
    public fun verifySignature(
        secrets: List<String>,
        header: String,
        rawBody: ByteArray,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ) {
        val secretBytesList = validateAndEncodeSecrets(secrets)
        try {
            if (toleranceSeconds < 0L) {
                throw WebhookVerificationException(
                    code = WebhookErrorCode.TIMESTAMP_OUT_OF_TOLERANCE,
                    message = "Webhook toleranceSeconds must be non-negative",
                )
            }
            if (nowEpochSeconds < 0L) {
                throw WebhookVerificationException(
                    code = WebhookErrorCode.TIMESTAMP_OUT_OF_TOLERANCE,
                    message = "Webhook nowEpochSeconds must be non-negative",
                )
            }

            val parsed = parseHeaderStrict(header)

            // Overflow-safe |now - t| for non-negative signed Long values.
            val delta = if (nowEpochSeconds >= parsed.timestamp) {
                nowEpochSeconds - parsed.timestamp
            } else {
                parsed.timestamp - nowEpochSeconds
            }
            if (delta > toleranceSeconds) {
                throw WebhookVerificationException(
                    code = WebhookErrorCode.TIMESTAMP_OUT_OF_TOLERANCE,
                    message = "Webhook timestamp is outside tolerance window",
                )
            }

            val prefixBytes = "${parsed.timestampRaw}.".encodeToByteArray(throwOnInvalidSequence = true)
            var matched = false
            for (secretBytes in secretBytesList) {
                var expectedDigest: ByteArray? = null
                try {
                    expectedDigest = PaymosCrypto.hmacSha256Parts(secretBytes, prefixBytes, rawBody)
                    for (candidate in parsed.v1Digests) {
                        matched = matched or PaymosCrypto.constantTimeEquals(expectedDigest, candidate)
                    }
                } finally {
                    expectedDigest?.fill(0)
                }
            }

            if (!matched) {
                throw WebhookVerificationException(
                    code = WebhookErrorCode.SIGNATURE_MISMATCH,
                    message = "Webhook signature does not match payload",
                )
            }
        } finally {
            for (sb in secretBytesList) {
                sb.fill(0)
            }
        }
    }

    /** Verifies `X-Webhook-Signature` against raw UTF-8 [rawBody] text using multiple [secrets]. */
    public fun verifySignature(
        secrets: List<String>,
        header: String,
        rawBody: String,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ) {
        verifySignature(
            secrets = secrets,
            header = header,
            rawBody = encodeWebhookBodyStrict(rawBody),
            toleranceSeconds = toleranceSeconds,
            nowEpochSeconds = nowEpochSeconds,
        )
    }

    /**
     * Boolean convenience wrapper around [verifySignature].
     * Returns `true` if verified, or `false` if signature/header/timestamp validation fails.
     * Note: still throws [WebhookVerificationException] with [WebhookErrorCode.INVALID_SECRET]
     * if [secrets] configuration itself is invalid.
     */
    public fun isValidSignature(
        secrets: List<String>,
        header: String,
        rawBody: ByteArray,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ): Boolean {
        return try {
            verifySignature(secrets, header, rawBody, toleranceSeconds, nowEpochSeconds)
            true
        } catch (ex: WebhookVerificationException) {
            if (ex.code == WebhookErrorCode.INVALID_SECRET) throw ex
            false
        }
    }

    /** Boolean convenience wrapper around [verifySignature] for a single [secret]. */
    public fun isValidSignature(
        secret: String,
        header: String,
        rawBody: ByteArray,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ): Boolean = isValidSignature(listOf(secret), header, rawBody, toleranceSeconds, nowEpochSeconds)

    /** Verifies `X-Webhook-Signature` and strictly parses the verified [WebhookEvent] envelope. */
    public fun verifyAndParse(
        secret: String,
        header: String,
        rawBody: ByteArray,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ): WebhookEvent = verifyAndParse(
        secrets = listOf(secret),
        header = header,
        rawBody = rawBody,
        toleranceSeconds = toleranceSeconds,
        nowEpochSeconds = nowEpochSeconds,
    )

    /** Verifies `X-Webhook-Signature` and strictly parses the verified [WebhookEvent] envelope. */
    public fun verifyAndParse(
        secret: String,
        header: String,
        rawBody: String,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ): WebhookEvent = verifyAndParse(
        secrets = listOf(secret),
        header = header,
        rawBody = rawBody,
        toleranceSeconds = toleranceSeconds,
        nowEpochSeconds = nowEpochSeconds,
    )

    /** Verifies `X-Webhook-Signature` using multiple [secrets] and strictly parses [WebhookEvent]. */
    public fun verifyAndParse(
        secrets: List<String>,
        header: String,
        rawBody: String,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ): WebhookEvent {
        if (rawBody.length > PaymosJson.MAX_INPUT_BYTES) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_PAYLOAD,
                message = "Webhook body exceeds maximum allowed size of ${PaymosJson.MAX_INPUT_BYTES} bytes",
            )
        }
        return verifyAndParse(
            secrets = secrets,
            header = header,
            rawBody = encodeWebhookBodyStrict(rawBody),
            toleranceSeconds = toleranceSeconds,
            nowEpochSeconds = nowEpochSeconds,
        )
    }

    /** Verifies `X-Webhook-Signature` using multiple [secrets] and strictly parses [WebhookEvent]. */
    public fun verifyAndParse(
        secrets: List<String>,
        header: String,
        rawBody: ByteArray,
        toleranceSeconds: Long = DEFAULT_TOLERANCE_SECONDS,
        nowEpochSeconds: Long,
    ): WebhookEvent {
        if (rawBody.size > PaymosJson.MAX_INPUT_BYTES) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_PAYLOAD,
                message = "Webhook body exceeds maximum allowed size of ${PaymosJson.MAX_INPUT_BYTES} bytes",
            )
        }

        verifySignature(
            secrets = secrets,
            header = header,
            rawBody = rawBody,
            toleranceSeconds = toleranceSeconds,
            nowEpochSeconds = nowEpochSeconds,
        )

        val bodyText = try {
            rawBody.decodeToString(throwOnInvalidSequence = true)
        } catch (ex: CharacterCodingException) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_PAYLOAD,
                message = "Webhook body is not valid UTF-8",
                cause = ex,
            )
        }

        val root = try {
            PaymosJson.parseObject(bodyText)
        } catch (ex: JsonParseException) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_PAYLOAD,
                message = "Webhook body is not a valid JSON object",
                cause = ex,
            )
        }

        val eventId = root.stringOrNull("event_id")
        val eventType = root.stringOrNull("event_type")
        val version = root.intOrNull("version")
        val occurredAt = root.longOrNull("occurred_at")
        val data = root.objectOrNull("data")

        if (eventId == null || eventId.isBlank() ||
            eventType == null || eventType.isBlank() ||
            version == null || version < 1 ||
            occurredAt == null || occurredAt < 0L ||
            data == null
        ) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_PAYLOAD,
                message = "Webhook event envelope is missing required fields",
            )
        }

        return WebhookEvent(
            eventId = eventId,
            eventType = eventType,
            version = version,
            occurredAt = occurredAt,
            data = data,
            rawBody = bodyText,
        )
    }

    private fun encodeWebhookBodyStrict(rawBody: String): ByteArray =
        try {
            rawBody.encodeToByteArray(throwOnInvalidSequence = true)
        } catch (ex: CharacterCodingException) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_PAYLOAD,
                message = "Webhook body contains invalid UTF-16 surrogate sequence",
                cause = ex,
            )
        }

    private fun validateAndEncodeSecrets(secrets: List<String>): List<ByteArray> {
        if (secrets.isEmpty()) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_SECRET,
                message = "At least one webhook secret is required",
            )
        }
        if (secrets.size > MAX_SECRETS) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.INVALID_SECRET,
                message = "Webhook secret count exceeds maximum of $MAX_SECRETS",
            )
        }
        val encoded = ArrayList<ByteArray>(secrets.size)
        try {
            for (secret in secrets) {
                if (secret.isEmpty() || secret.isBlank() || PaymosSecurity.hasControlChars(secret)) {
                    throw WebhookVerificationException(
                        code = WebhookErrorCode.INVALID_SECRET,
                        message = "Webhook secret must be non-blank and free of control characters",
                    )
                }
                val bytes = try {
                    secret.encodeToByteArray(throwOnInvalidSequence = true)
                } catch (ex: CharacterCodingException) {
                    throw WebhookVerificationException(
                        code = WebhookErrorCode.INVALID_SECRET,
                        message = "Webhook secret contains invalid UTF-16 surrogate sequence",
                        cause = ex,
                    )
                }
                encoded.add(bytes)
            }
            return encoded
        } catch (ex: Throwable) {
            for (b in encoded) b.fill(0)
            throw ex
        }
    }

    private fun parseHeaderStrict(header: String): ParsedHeader {
        if (header.isEmpty() || header.length > MAX_HEADER_LENGTH) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.MALFORMED_HEADER,
                message = "Webhook signature header must be between 1 and $MAX_HEADER_LENGTH characters",
            )
        }
        if (!PaymosSecurity.isPrintableAsciiHeaderToken(header)) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.MALFORMED_HEADER,
                message = "Webhook signature header must contain strictly printable ASCII (0x21..0x7E)",
            )
        }

        val segments = header.split(',')
        if (segments.size > MAX_SEGMENTS) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.MALFORMED_HEADER,
                message = "Webhook signature header exceeds maximum segment count of $MAX_SEGMENTS",
            )
        }

        var timestamp: Long? = null
        var timestampRaw: String? = null
        val v1Digests = ArrayList<ByteArray>()

        for (segment in segments) {
            if (segment.isEmpty()) {
                throw WebhookVerificationException(
                    code = WebhookErrorCode.MALFORMED_HEADER,
                    message = "Webhook signature header contains an empty segment",
                )
            }
            val eqIdx = segment.indexOf('=')
            if (eqIdx <= 0 || eqIdx == segment.length - 1) {
                throw WebhookVerificationException(
                    code = WebhookErrorCode.MALFORMED_HEADER,
                    message = "Webhook signature header segment is malformed",
                )
            }
            val key = segment.substring(0, eqIdx)
            val value = segment.substring(eqIdx + 1)

            when (key) {
                "t" -> {
                    if (timestamp != null) {
                        throw WebhookVerificationException(
                            code = WebhookErrorCode.MALFORMED_HEADER,
                            message = "Webhook signature header contains duplicate 't=' timestamp",
                        )
                    }
                    if (value.isEmpty() || value.length > 19 || (value.length > 1 && value[0] == '0')) {
                        throw WebhookVerificationException(
                            code = WebhookErrorCode.MALFORMED_HEADER,
                            message = "Webhook signature timestamp 't=' is malformed",
                        )
                    }
                    for (c in value) {
                        if (c !in '0'..'9') {
                            throw WebhookVerificationException(
                                code = WebhookErrorCode.MALFORMED_HEADER,
                                message = "Webhook signature timestamp 't=' must contain ASCII digits only",
                            )
                        }
                    }
                    val parsedTs = value.toLongOrNull()
                        ?: throw WebhookVerificationException(
                            code = WebhookErrorCode.MALFORMED_HEADER,
                            message = "Webhook signature timestamp 't=' overflows 64-bit integer",
                        )
                    timestamp = parsedTs
                    timestampRaw = value
                }
                "v1" -> {
                    if (value.length != SIGNATURE_HEX_LENGTH) {
                        throw WebhookVerificationException(
                            code = WebhookErrorCode.MALFORMED_HEADER,
                            message = "Webhook signature 'v1=' must be exactly $SIGNATURE_HEX_LENGTH lowercase hex characters",
                        )
                    }
                    val digest = PaymosCrypto.hexDecodeLowerStrict(value)
                        ?: throw WebhookVerificationException(
                            code = WebhookErrorCode.MALFORMED_HEADER,
                            message = "Webhook signature 'v1=' must be valid lowercase hex",
                        )
                    v1Digests.add(digest)
                }
                else -> {
                    if (!isValidSegmentKey(key)) {
                        throw WebhookVerificationException(
                            code = WebhookErrorCode.MALFORMED_HEADER,
                            message = "Webhook signature header contains invalid key syntax",
                        )
                    }
                }
            }
        }

        if (timestamp == null || timestampRaw == null || v1Digests.isEmpty()) {
            throw WebhookVerificationException(
                code = WebhookErrorCode.MALFORMED_HEADER,
                message = "Webhook signature header must include 't=' and at least one 'v1=' signature",
            )
        }

        return ParsedHeader(
            timestamp = timestamp,
            timestampRaw = timestampRaw,
            v1Digests = v1Digests,
        )
    }

    private fun isValidSegmentKey(key: String): Boolean {
        for (c in key) {
            val ok = (c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9') || c == '_' || c == '-'
            if (!ok) return false
        }
        return true
    }

    private class ParsedHeader(
        val timestamp: Long,
        val timestampRaw: String,
        val v1Digests: List<ByteArray>,
    )
}
