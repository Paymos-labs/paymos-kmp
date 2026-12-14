package io.paymos.kmp

/** Base exception for all Paymos SDK failures. Never includes API secrets in messages or [toString]. */
public open class PaymosException(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

/** One field-level entry from an RFC 9457 Problem Details `errors` array. */
public data class ProblemError(
    val code: String,
    val field: String?,
    val message: String,
)

/** Parsed RFC 9457 Problem Details object returned by the Paymos Merchant API. */
public data class ProblemDetails(
    val type: String,
    val title: String,
    val status: Int,
    val detail: String,
    val code: String,
    val field: String? = null,
    val errors: List<ProblemError> = emptyList(),
)

/** Non-success HTTP response returned by the Paymos Merchant API. */
public open class PaymosApiException(
    public val statusCode: Int,
    public val kind: String,
    public val responseBody: String,
    public val problem: ProblemDetails? = null,
    public val retryAfterSeconds: Long? = null,
    message: String = buildMessage(statusCode, responseBody, problem),
) : PaymosException(message) {

    /** Authoritative Paymos error code from Problem Details, or empty string when unavailable. */
    public val errorCode: String
        get() = problem?.code ?: ""

    /** Optional request-level field name from Problem Details. */
    public val field: String?
        get() = problem?.field

    /** Human-readable detail from Problem Details, or empty string when unavailable. */
    public val detail: String
        get() = problem?.detail ?: ""

    /** Field-level validation errors from Problem Details. */
    public val errors: List<ProblemError>
        get() = problem?.errors ?: emptyList()

    public companion object {
        private const val MAX_MESSAGE_SUMMARY_CHARS = 256

        /** Maps an HTTP status code to the canonical cross-SDK error kind from `contract.json`. */
        public fun kindForStatus(statusCode: Int): String = when (statusCode) {
            400 -> "validation"
            401 -> "authentication"
            403 -> "permission"
            404 -> "not_found"
            409 -> "conflict"
            410 -> "gone"
            429 -> "rate_limit"
            500 -> "server"
            503 -> "unavailable"
            else -> if (statusCode >= 500) "server" else "api"
        }

        /** Parses an API error response into the concrete typed exception subclass. */
        public fun fromResponse(
            statusCode: Int,
            responseBody: String,
            retryAfterSeconds: Long? = null,
            maxInputBytes: Int = PaymosJson.MAX_INPUT_BYTES,
        ): PaymosApiException {
            val parsedProblem = tryParseProblemDetails(statusCode, responseBody, maxInputBytes)
            return when (statusCode) {
                400 -> ValidationException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                401 -> AuthenticationException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                403 -> PermissionException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                404 -> NotFoundException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                409 -> ConflictException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                410 -> GoneException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                429 -> RateLimitException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                503 -> UnavailableException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                in 500..599 -> ServerException(statusCode, responseBody, parsedProblem, retryAfterSeconds)
                else -> PaymosApiException(
                    statusCode = statusCode,
                    kind = kindForStatus(statusCode),
                    responseBody = responseBody,
                    problem = parsedProblem,
                    retryAfterSeconds = retryAfterSeconds,
                )
            }
        }

        /** Parses RFC 9457 Problem Details when the body matches the Paymos Problem Details shape. */
        public fun tryParseProblemDetails(
            statusCode: Int,
            responseBody: String,
            maxInputBytes: Int = PaymosJson.MAX_INPUT_BYTES,
        ): ProblemDetails? {
            if (responseBody.isEmpty()) return null
            val obj = try {
                PaymosJson.parseObject(responseBody, maxInputBytes = maxInputBytes)
            } catch (_: JsonParseException) {
                return null
            }
            val type = obj.stringOrNull("type") ?: return null
            val title = obj.stringOrNull("title") ?: return null
            val status = obj.intOrNull("status") ?: return null
            if (status != statusCode) return null
            val detail = obj.stringOrNull("detail") ?: return null
            val code = obj.stringOrNull("code") ?: return null
            val field = obj.stringOrNull("field")

            val parsedErrors = mutableListOf<ProblemError>()
            val rawErrors = obj.arrayOrNull("errors")
            if (rawErrors != null) {
                for (entry in rawErrors.elements) {
                    val item = entry as? JsonObject ?: continue
                    val itemCode = item.stringOrNull("code") ?: continue
                    val itemMessage = item.stringOrNull("message") ?: continue
                    val itemField = item.stringOrNull("field")
                    parsedErrors.add(ProblemError(code = itemCode, field = itemField, message = itemMessage))
                }
            }

            return ProblemDetails(
                type = type,
                title = title,
                status = status,
                detail = detail,
                code = code,
                field = field,
                errors = parsedErrors.toList(),
            )
        }

        private fun buildMessage(statusCode: Int, responseBody: String, problem: ProblemDetails?): String {
            val rawSummary = when {
                problem != null && problem.detail.isNotEmpty() -> problem.detail
                problem != null && problem.code.isNotEmpty() -> problem.code
                responseBody.isEmpty() -> "empty response"
                else -> responseBody
            }
            val sanitized = sanitizeForMessage(rawSummary)
            return "Paymos API $statusCode: $sanitized"
        }

        private fun sanitizeForMessage(raw: String): String {
            val truncated = raw.length > MAX_MESSAGE_SUMMARY_CHARS
            val limit = if (truncated) MAX_MESSAGE_SUMMARY_CHARS else raw.length
            val sb = StringBuilder(limit + if (truncated) 3 else 0)
            for (i in 0 until limit) {
                val c = raw[i]
                val isCtrl = c.code < 0x20 || c.code == 0x7f || c.code in 0x80..0x9f
                sb.append(if (isCtrl) ' ' else c)
            }
            if (truncated) sb.append("...")
            return sb.toString()
        }
    }
}

/** HTTP 400 validation error (`kind = "validation"`). */
public class ValidationException(
    statusCode: Int = 400,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
) : PaymosApiException(statusCode, "validation", responseBody, problem, retryAfterSeconds)

/** HTTP 401 authentication error (`kind = "authentication"`). Base class for [PermissionException]. */
public open class AuthenticationException(
    statusCode: Int = 401,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
    kind: String = "authentication",
) : PaymosApiException(statusCode, kind, responseBody, problem, retryAfterSeconds)

/** HTTP 403 permission or business-policy error (`kind = "permission"`, subtype of [AuthenticationException]). */
public class PermissionException(
    statusCode: Int = 403,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
) : AuthenticationException(statusCode, responseBody, problem, retryAfterSeconds, kind = "permission")

/** HTTP 404 resource not found error (`kind = "not_found"`). */
public class NotFoundException(
    statusCode: Int = 404,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
) : PaymosApiException(statusCode, "not_found", responseBody, problem, retryAfterSeconds)

/** HTTP 409 conflict / idempotency mismatch error (`kind = "conflict"`). */
public class ConflictException(
    statusCode: Int = 409,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
) : PaymosApiException(statusCode, "conflict", responseBody, problem, retryAfterSeconds)

/** HTTP 410 resource gone error (`kind = "gone"`). */
public class GoneException(
    statusCode: Int = 410,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
) : PaymosApiException(statusCode, "gone", responseBody, problem, retryAfterSeconds)

/** HTTP 429 rate-limit error (`kind = "rate_limit"`). */
public class RateLimitException(
    statusCode: Int = 429,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
) : PaymosApiException(statusCode, "rate_limit", responseBody, problem, retryAfterSeconds)

/** HTTP 500 (or other 5xx) server error (`kind = "server"`). Base class for [UnavailableException]. */
public open class ServerException(
    statusCode: Int = 500,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
    kind: String = "server",
) : PaymosApiException(statusCode, kind, responseBody, problem, retryAfterSeconds)

/** HTTP 503 service unavailable error (`kind = "unavailable"`, subtype of [ServerException]). */
public class UnavailableException(
    statusCode: Int = 503,
    responseBody: String,
    problem: ProblemDetails? = null,
    retryAfterSeconds: Long? = null,
) : ServerException(statusCode, responseBody, problem, retryAfterSeconds, kind = "unavailable")

/** Structured failure reason for webhook signature and payload verification. */
public enum class WebhookErrorCode {
    INVALID_SECRET,
    MALFORMED_HEADER,
    TIMESTAMP_OUT_OF_TOLERANCE,
    SIGNATURE_MISMATCH,
    INVALID_PAYLOAD,
}

/** Thrown when webhook signature verification, replay checks, or envelope validation fails. */
public class WebhookVerificationException(
    public val code: WebhookErrorCode,
    message: String,
    cause: Throwable? = null,
) : PaymosException(message, cause)

/** Thrown when an HTTP transport error, timeout, or response-size cap violation occurs. */
public class TransportException(
    message: String,
    cause: Throwable? = null,
    public val retryable: Boolean = true,
) : PaymosException(message, cause)

/** Thrown when cursor pagination encounters invalid limits or a repeated/invalid cursor. */
public class PaginationException(
    message: String,
    cause: Throwable? = null,
) : PaymosException(message, cause)

/** Thrown when strict RFC 8259 JSON parsing or serialization fails. */
public class JsonParseException(
    message: String,
    cause: Throwable? = null,
) : PaymosException(message, cause)
