package io.paymos.kmp

/**
 * Pure-Kotlin URL, path-segment, and hosted-checkout origin validators shared across all KMP targets.
 */
public object PaymosSecurity {
    public const val MAX_PATH_ID_LENGTH: Int = 128
    public const val MAX_URL_LENGTH: Int = 2048

    /**
     * Validates an API base origin URL (default `https://api.paymos.io`).
     *
     * Rules:
     * - Requires `https://` scheme; permits `http://` ONLY for `127.0.0.1`, `localhost`, or `[::1]`
     *   when [allowInsecureLocalhost] is `true`.
     * - Strictly validates hostnames and RFC 4291 IPv6 bracketed literals.
     * - Rejects userinfo (`@`), non-root paths, query strings (`?`), fragments (`#`),
     *   whitespace, backslashes, and C0/C1/NBSP/BOM control characters.
     * - Returns the normalized origin without a trailing slash.
     */
    public fun validateBaseUrl(url: String, allowInsecureLocalhost: Boolean = false): String {
        if (url.isEmpty() || url.length > MAX_URL_LENGTH) {
            throw IllegalArgumentException("Base URL must be between 1 and $MAX_URL_LENGTH characters")
        }
        if (hasWhitespaceOrControl(url) || url.contains('\\')) {
            throw IllegalArgumentException("Base URL must not contain whitespace, backslashes, or control characters")
        }

        val schemeSep = url.indexOf("://")
        if (schemeSep <= 0) {
            throw IllegalArgumentException("Base URL must include an explicit scheme (https://)")
        }
        val scheme = asciiLowercase(url.substring(0, schemeSep))
        val afterScheme = url.substring(schemeSep + 3)
        if (afterScheme.isEmpty()) {
            throw IllegalArgumentException("Base URL must include a host")
        }

        if (afterScheme.contains('?') || afterScheme.contains('#')) {
            throw IllegalArgumentException("Base URL must not contain query or fragment components")
        }

        val slashIdx = afterScheme.indexOf('/')
        val authority: String
        val path: String
        if (slashIdx >= 0) {
            authority = afterScheme.substring(0, slashIdx)
            path = afterScheme.substring(slashIdx)
        } else {
            authority = afterScheme
            path = ""
        }

        if (path.isNotEmpty() && path != "/") {
            throw IllegalArgumentException("Base URL must be an origin without a path")
        }
        if (authority.isEmpty() || authority.contains('@')) {
            throw IllegalArgumentException("Base URL must not contain userinfo or an empty host")
        }

        val (rawHost, port) = splitHostAndPort(authority)
        val hostLower = asciiLowercase(rawHost)
        validateHostSyntax(hostLower)

        val isLoopback = hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "[::1]"
        when (scheme) {
            "https" -> Unit
            "http" -> {
                if (!allowInsecureLocalhost || !isLoopback) {
                    throw IllegalArgumentException(
                        "Base URL must use https:// (http:// is allowed only for localhost/127.0.0.1 when allowInsecureLocalhost=true)"
                    )
                }
            }
            else -> throw IllegalArgumentException("Base URL scheme must be https")
        }

        return if (port != null) "$scheme://$hostLower:$port" else "$scheme://$hostLower"
    }

    /**
     * Validates a Paymos resource path identifier (e.g., invoice, withdrawal, refund, or channel ID).
     *
     * Rejects blank values, length > 128, `/`, `\`, `..`, `%`, `?`, `#`, whitespace, and C0/C1/NBSP/BOM control chars.
     */
    public fun validatePathId(id: String, fieldName: String = "id"): String {
        if (id.isEmpty() || id.isBlank()) {
            throw IllegalArgumentException("$fieldName is required")
        }
        if (id.length > MAX_PATH_ID_LENGTH) {
            throw IllegalArgumentException("$fieldName must not exceed $MAX_PATH_ID_LENGTH characters")
        }
        if (id == "." || id == ".." || id.contains("..")) {
            throw IllegalArgumentException("$fieldName must not contain path traversal sequences")
        }
        for (c in id) {
            if (isControlOrDisallowedSpace(c) || c.isWhitespace()) {
                throw IllegalArgumentException("$fieldName must not contain whitespace or control characters")
            }
            if (c == '/' || c == '\\' || c == '%' || c == '?' || c == '#') {
                throw IllegalArgumentException("$fieldName contains forbidden path character '$c'")
            }
        }
        return id
    }

    /**
     * Validates a Paymos hosted checkout / payment redirect URL (`payment_url`).
     *
     * Rules:
     * - Allows ONLY `https://` on `checkout.paymos.io`, `pay.paymos.io`, `paymos.io`, or `*.paymos.io`.
     * - Requires strictly printable ASCII (`0x21..0x7E`) and rejects `"`, `<`, `>`, `` ` ``, `{`, `}`, `|`, `^`, `\`.
     * - Rejects explicit ports, userinfo (`@`), empty path segments (`//` in path),
     *   malformed `%` escapes, percent-encoded controls (`%00`–`%1F`, `%7F`),
     *   and path traversal tokens (`..`, `%2e`, `%2f`, `%5c`, `%25`, case-insensitive).
     */
    public fun validateCheckoutUrl(url: String): String {
        if (url.isEmpty() || url.length > MAX_URL_LENGTH) {
            throw IllegalArgumentException("Checkout URL must be between 1 and $MAX_URL_LENGTH characters")
        }
        for (c in url) {
            if (c.code !in 0x21..0x7e) {
                throw IllegalArgumentException("Checkout URL must contain strictly printable ASCII without whitespace or control characters")
            }
            if (c == '\\' || c == '"' || c == '<' || c == '>' || c == '`' || c == '{' || c == '}' || c == '|' || c == '^') {
                throw IllegalArgumentException("Checkout URL contains unsafe character '$c'")
            }
        }

        validatePercentEncodingStrict(url)

        val schemeSep = url.indexOf("://")
        if (schemeSep <= 0) {
            throw IllegalArgumentException("Checkout URL must use https://")
        }
        val scheme = asciiLowercase(url.substring(0, schemeSep))
        if (scheme != "https") {
            throw IllegalArgumentException("Checkout URL must use https://")
        }

        val afterScheme = url.substring(schemeSep + 3)
        if (afterScheme.isEmpty()) {
            throw IllegalArgumentException("Checkout URL must include a host")
        }

        val delimIdx = findFirstDelimiter(afterScheme)
        val authority = if (delimIdx >= 0) afterScheme.substring(0, delimIdx) else afterScheme
        val rest = if (delimIdx >= 0) afterScheme.substring(delimIdx) else ""

        if (authority.isEmpty() || authority.contains('@')) {
            throw IllegalArgumentException("Checkout URL must not contain userinfo")
        }
        if (authority.contains(':')) {
            throw IllegalArgumentException("Checkout URL must not include an explicit port")
        }

        val host = asciiLowercase(authority)
        if (!isAllowedPaymosHost(host)) {
            throw IllegalArgumentException("Checkout URL host must be paymos.io or a *.paymos.io subdomain")
        }

        val pathEnd = findQueryOrFragment(rest)
        val pathPart = if (pathEnd >= 0) rest.substring(0, pathEnd) else rest
        if (pathPart.contains("//")) {
            throw IllegalArgumentException("Checkout URL path must not contain empty '//' segments")
        }

        val lowerRest = asciiLowercase(rest)
        if (lowerRest.contains("..") ||
            lowerRest.contains("%2e") ||
            lowerRest.contains("%2f") ||
            lowerRest.contains("%5c") ||
            lowerRest.contains("%25")
        ) {
            throw IllegalArgumentException("Checkout URL must not contain path traversal or encoded delimiter sequences")
        }

        return url
    }

    internal fun hasControlChars(value: String): Boolean {
        for (c in value) {
            if (isControlOrDisallowedSpace(c)) return true
        }
        return false
    }

    internal fun hasWhitespaceOrControl(value: String): Boolean {
        for (c in value) {
            if (c.code <= 0x20 || isControlOrDisallowedSpace(c) || c.isWhitespace()) return true
        }
        return false
    }

    internal fun isPrintableAsciiHeaderToken(value: String): Boolean {
        if (value.isEmpty()) return false
        for (c in value) {
            if (c.code !in 0x21..0x7e) return false
        }
        return true
    }

    internal fun isPrintableAsciiHeaderValue(value: String): Boolean {
        if (value.isEmpty()) return false
        for (c in value) {
            if (c.code !in 0x20..0x7e) return false
        }
        return true
    }

    internal fun asciiLowercase(value: String): String {
        val out = CharArray(value.length)
        for (i in value.indices) {
            val c = value[i]
            out[i] = if (c in 'A'..'Z') (c.code + 32).toChar() else c
        }
        return out.concatToString()
    }

    internal fun asciiUppercase(value: String): String {
        val out = CharArray(value.length)
        for (i in value.indices) {
            val c = value[i]
            out[i] = if (c in 'a'..'z') (c.code - 32).toChar() else c
        }
        return out.concatToString()
    }

    private fun isControlOrDisallowedSpace(c: Char): Boolean {
        val code = c.code
        return code < 0x20 || code == 0x7f || code in 0x80..0x9f || code == 0x00a0 || code == 0xfeff
    }

    private fun validatePercentEncodingStrict(url: String) {
        var i = 0
        while (i < url.length) {
            if (url[i] == '%') {
                if (i + 2 >= url.length) {
                    throw IllegalArgumentException("Checkout URL contains truncated percent-encoding")
                }
                val hi = asciiHexDigit(url[i + 1])
                val lo = asciiHexDigit(url[i + 2])
                if (hi < 0 || lo < 0) {
                    throw IllegalArgumentException("Checkout URL contains malformed percent-encoding")
                }
                val byteVal = (hi shl 4) or lo
                if (byteVal <= 0x1f || byteVal == 0x7f) {
                    throw IllegalArgumentException("Checkout URL must not contain percent-encoded control characters")
                }
                i += 3
            } else {
                i++
            }
        }
    }

    private fun asciiHexDigit(c: Char): Int = when (c) {
        in '0'..'9' -> c.code - '0'.code
        in 'a'..'f' -> c.code - 'a'.code + 10
        in 'A'..'F' -> c.code - 'A'.code + 10
        else -> -1
    }

    private fun findFirstDelimiter(s: String): Int {
        for (i in s.indices) {
            val c = s[i]
            if (c == '/' || c == '?' || c == '#') return i
        }
        return -1
    }

    private fun findQueryOrFragment(s: String): Int {
        for (i in s.indices) {
            val c = s[i]
            if (c == '?' || c == '#') return i
        }
        return -1
    }

    private fun splitHostAndPort(authority: String): Pair<String, Int?> {
        if (authority.startsWith("[")) {
            val closeIdx = authority.indexOf(']')
            if (closeIdx <= 1) {
                throw IllegalArgumentException("Malformed IPv6 host in URL")
            }
            val host = authority.substring(0, closeIdx + 1)
            val tail = authority.substring(closeIdx + 1)
            if (tail.isEmpty()) return host to null
            if (!tail.startsWith(":")) {
                throw IllegalArgumentException("Malformed port after IPv6 host")
            }
            val port = parseStrictPort(tail.substring(1))
            return host to port
        }

        val firstColon = authority.indexOf(':')
        if (firstColon < 0) return authority to null
        val lastColon = authority.lastIndexOf(':')
        if (firstColon != lastColon) {
            throw IllegalArgumentException("Malformed authority in URL")
        }
        val host = authority.substring(0, firstColon)
        val port = parseStrictPort(authority.substring(firstColon + 1))
        return host to port
    }

    private fun parseStrictPort(raw: String): Int {
        if (raw.isEmpty() || raw.length > 5 || (raw.length > 1 && raw[0] == '0')) {
            throw IllegalArgumentException("Invalid port in URL")
        }
        for (c in raw) {
            if (c !in '0'..'9') throw IllegalArgumentException("Invalid port in URL")
        }
        val port = raw.toIntOrNull() ?: throw IllegalArgumentException("Invalid port in URL")
        if (port !in 1..65535) throw IllegalArgumentException("Port out of valid range 1..65535")
        return port
    }

    private fun validateHostSyntax(host: String) {
        if (host.isEmpty()) throw IllegalArgumentException("Host cannot be empty")
        if (host.startsWith("[") && host.endsWith("]")) {
            val inner = host.substring(1, host.length - 1)
            validateStrictIpv6Literal(inner)
            return
        }
        if (host.startsWith(".") || host.endsWith(".") || host.contains("..")) {
            throw IllegalArgumentException("Invalid hostname syntax")
        }
        val labels = host.split('.')
        for (label in labels) {
            if (label.isEmpty() || label.length > 63) {
                throw IllegalArgumentException("Invalid hostname label")
            }
            if (label.first() == '-' || label.last() == '-') {
                throw IllegalArgumentException("Hostname label cannot start or end with '-'")
            }
            for (c in label) {
                val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '-'
                if (!ok) throw IllegalArgumentException("Invalid hostname character '$c'")
            }
        }
    }

    private fun validateStrictIpv6Literal(inner: String) {
        if (inner.isEmpty() || !inner.contains(':') || inner.contains(":::")) {
            throw IllegalArgumentException("Invalid IPv6 address literal")
        }
        val firstDouble = inner.indexOf("::")
        if (firstDouble >= 0) {
            if (inner.indexOf("::", firstDouble + 2) >= 0) {
                throw IllegalArgumentException("IPv6 address literal may contain at most one '::'")
            }
            val left = inner.substring(0, firstDouble)
            val right = inner.substring(firstDouble + 2)
            val leftGroups = if (left.isEmpty()) emptyList() else left.split(':')
            val rightGroups = if (right.isEmpty()) emptyList() else right.split(':')
            if (leftGroups.size + rightGroups.size > 7) {
                throw IllegalArgumentException("IPv6 address literal has too many groups")
            }
            for (g in leftGroups) validateIpv6Hextet(g)
            for (g in rightGroups) validateIpv6Hextet(g)
        } else {
            val groups = inner.split(':')
            if (groups.size != 8) {
                throw IllegalArgumentException("Uncompressed IPv6 address literal must have 8 groups")
            }
            for (g in groups) validateIpv6Hextet(g)
        }
    }

    private fun validateIpv6Hextet(group: String) {
        if (group.isEmpty() || group.length > 4) {
            throw IllegalArgumentException("Invalid IPv6 hextet '$group'")
        }
        for (c in group) {
            if (c !in '0'..'9' && c !in 'a'..'f') {
                throw IllegalArgumentException("Invalid IPv6 hextet character '$c'")
            }
        }
    }

    private fun isAllowedPaymosHost(host: String): Boolean {
        if (host.startsWith(".") || host.endsWith(".") || host.contains("..")) return false
        if (host == "paymos.io") return true
        if (!host.endsWith(".paymos.io")) return false
        val prefix = host.removeSuffix(".paymos.io")
        if (prefix.isEmpty()) return false
        val labels = prefix.split('.')
        for (label in labels) {
            if (label.isEmpty() || label.length > 63) return false
            if (label.first() == '-' || label.last() == '-') return false
            for (c in label) {
                val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '-'
                if (!ok) return false
            }
        }
        return true
    }
}
