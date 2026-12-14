package io.paymos.kmp

/** Strict RFC 8259 JSON value AST with zero external dependencies. */
public sealed class JsonValue {
    /** Serializes this value to canonical RFC 8259 JSON. */
    public fun toJsonString(): String = PaymosJson.stringify(this)
}

/** JSON `null` literal. */
public data object JsonNull : JsonValue()

/** JSON boolean literal (`true` or `false`). */
public data class JsonBoolean(public val value: Boolean) : JsonValue()

/**
 * JSON number represented by its exact validated RFC 8259 decimal token [raw].
 *
 * Keeping the exact lexical representation avoids IEEE 754 precision loss for large integers
 * and financial values.
 */
public data class JsonNumber(public val raw: String) : JsonValue() {
    init {
        PaymosJson.validateNumberToken(raw)
    }

    public constructor(value: Int) : this(value.toString())
    public constructor(value: Long) : this(value.toString())

    /** True when the lexical token has no fractional part or exponent. */
    public val isIntegerLiteral: Boolean
        get() = !raw.contains('.') && !raw.contains('e') && !raw.contains('E')

    /** Parses this token as an exact [Long], or returns `null` if non-integral or out of range. */
    public fun toLongOrNull(): Long? = if (isIntegerLiteral) raw.toLongOrNull() else null

    /** Parses this token as an exact [Int], or returns `null` if non-integral or out of range. */
    public fun toIntOrNull(): Int? = if (isIntegerLiteral) raw.toIntOrNull() else null

    /** Parses this token as a [Double], returning `null` if non-finite. */
    public fun toDoubleOrNull(): Double? {
        val parsed = raw.toDoubleOrNull() ?: return null
        return if (parsed.isFinite()) parsed else null
    }
}

/** JSON string value. */
public data class JsonString(public val value: String) : JsonValue()

/** JSON array value with a strictly unmodifiable defensive copy of [elements]. */
public class JsonArray(elements: List<JsonValue>) : JsonValue() {
    public val elements: List<JsonValue> = ReadOnlyJsonList(ArrayList(elements))

    public val size: Int get() = elements.size
    public fun isEmpty(): Boolean = elements.isEmpty()
    public operator fun get(index: Int): JsonValue = elements[index]

    override fun equals(other: Any?): Boolean =
        this === other || (other is JsonArray && elements == other.elements)

    override fun hashCode(): Int = elements.hashCode()
    override fun toString(): String = toJsonString()
}

/** JSON object value preserving insertion order with a strictly unmodifiable defensive copy of [fields]. */
public class JsonObject(fields: Map<String, JsonValue>) : JsonValue() {
    public val fields: Map<String, JsonValue> = ReadOnlyJsonMap(LinkedHashMap(fields))

    public val size: Int get() = fields.size
    public fun isEmpty(): Boolean = fields.isEmpty()
    public fun containsKey(key: String): Boolean = fields.containsKey(key)
    public operator fun get(key: String): JsonValue? = fields[key]

    public fun stringOrNull(key: String): String? = (fields[key] as? JsonString)?.value
    public fun booleanOrNull(key: String): Boolean? = (fields[key] as? JsonBoolean)?.value
    public fun numberOrNull(key: String): JsonNumber? = fields[key] as? JsonNumber
    public fun intOrNull(key: String): Int? = (fields[key] as? JsonNumber)?.toIntOrNull()
    public fun longOrNull(key: String): Long? = (fields[key] as? JsonNumber)?.toLongOrNull()
    public fun objectOrNull(key: String): JsonObject? = fields[key] as? JsonObject
    public fun arrayOrNull(key: String): JsonArray? = fields[key] as? JsonArray

    /** Walks a nested object path and returns the target [JsonValue], or `null` if absent. */
    public fun path(vararg keys: String): JsonValue? {
        var current: JsonValue = this
        for (k in keys) {
            val obj = current as? JsonObject ?: return null
            current = obj[k] ?: return null
        }
        return current
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is JsonObject && fields == other.fields)

    override fun hashCode(): Int = fields.hashCode()
    override fun toString(): String = toJsonString()
}

private class ReadOnlyJsonList<E>(private val backing: List<E>) : AbstractList<E>() {
    override val size: Int get() = backing.size
    override fun get(index: Int): E = backing[index]
}

private class ReadOnlyJsonEntry<K, V>(
    override val key: K,
    override val value: V,
) : Map.Entry<K, V> {
    override fun equals(other: Any?): Boolean =
        other is Map.Entry<*, *> && key == other.key && value == other.value

    override fun hashCode(): Int = (key?.hashCode() ?: 0) xor (value?.hashCode() ?: 0)
    override fun toString(): String = "$key=$value"
}

private class ReadOnlyJsonEntrySet<K, V>(
    private val backing: LinkedHashMap<K, V>,
) : AbstractSet<Map.Entry<K, V>>() {
    override val size: Int get() = backing.size
    override fun iterator(): Iterator<Map.Entry<K, V>> {
        val delegate = backing.entries.iterator()
        return object : Iterator<Map.Entry<K, V>> {
            override fun hasNext(): Boolean = delegate.hasNext()
            override fun next(): Map.Entry<K, V> {
                val e = delegate.next()
                return ReadOnlyJsonEntry(e.key, e.value)
            }
        }
    }
}

private class ReadOnlyJsonMap<K, V>(
    private val backing: LinkedHashMap<K, V>,
) : AbstractMap<K, V>() {
    override val entries: Set<Map.Entry<K, V>> = ReadOnlyJsonEntrySet(backing)
    override val size: Int get() = backing.size
    override fun containsKey(key: K): Boolean = backing.containsKey(key)
    override fun get(key: K): V? = backing[key]
}

/** DSL builder for creating immutable [JsonObject] instances. */
public class JsonObjectBuilder {
    private val map = LinkedHashMap<String, JsonValue>()

    public fun put(key: String, value: JsonValue) {
        map[key] = value
    }

    public fun put(key: String, value: String) {
        map[key] = JsonString(value)
    }

    public fun put(key: String, value: Int) {
        map[key] = JsonNumber(value)
    }

    public fun put(key: String, value: Long) {
        map[key] = JsonNumber(value)
    }

    public fun put(key: String, value: Boolean) {
        map[key] = JsonBoolean(value)
    }

    public fun putNull(key: String) {
        map[key] = JsonNull
    }

    public fun putIfNotNull(key: String, value: String?) {
        if (value != null) map[key] = JsonString(value)
    }

    public fun putIfNotNull(key: String, value: JsonValue?) {
        if (value != null) map[key] = value
    }

    internal fun build(): JsonObject = JsonObject(map)
}

/** Creates an immutable [JsonObject] using [JsonObjectBuilder]. */
public fun jsonObject(block: JsonObjectBuilder.() -> Unit): JsonObject =
    JsonObjectBuilder().apply(block).build()

/** Creates an immutable [JsonArray] from [elements]. */
public fun jsonArray(vararg elements: JsonValue): JsonArray = JsonArray(elements.toList())

/**
 * Zero-dependency strict RFC 8259 JSON parser and serializer.
 *
 * Security limits and strict rules:
 * - Default maximum input size: 1 MiB (1,048,576 UTF-8 bytes), configurable via [maxInputBytes]
 * - Maximum nesting depth: 64 (enforced symmetrically in both [parse] and [stringify])
 * - Maximum number literal length: 128 characters
 * - Rejects duplicate object keys
 * - Rejects trailing non-whitespace tokens
 * - Rejects leading zeros on numbers (`01`, `-01`)
 * - Rejects unescaped ASCII control characters (`0x00..0x1F`)
 * - Rejects non-ASCII hex escapes and lone UTF-16 surrogates (escaped or raw)
 */
public object PaymosJson {
    public const val MAX_INPUT_BYTES: Int = 1_048_576
    public const val MAX_NESTING_DEPTH: Int = 64
    public const val MAX_NUMBER_LENGTH: Int = 128

    /** Parses [input] strictly according to RFC 8259 and [maxInputBytes] / depth limits. */
    public fun parse(input: String, maxInputBytes: Int = MAX_INPUT_BYTES): JsonValue {
        if (maxInputBytes < 1) {
            throw IllegalArgumentException("maxInputBytes must be positive")
        }
        if (input.length > maxInputBytes) {
            throw JsonParseException("JSON input exceeds maximum allowed size of $maxInputBytes bytes")
        }
        val utf8Bytes = try {
            input.encodeToByteArray(throwOnInvalidSequence = true)
        } catch (ex: CharacterCodingException) {
            throw JsonParseException("JSON input contains lone UTF-16 surrogate", ex)
        }
        if (utf8Bytes.size > maxInputBytes) {
            throw JsonParseException("JSON input exceeds maximum allowed size of $maxInputBytes bytes")
        }
        val parser = Parser(input)
        parser.skipWhitespace()
        if (parser.eof()) {
            throw JsonParseException("JSON input is empty")
        }
        val value = parser.parseValue(depth = 0)
        parser.skipWhitespace()
        if (!parser.eof()) {
            throw JsonParseException("Unexpected trailing data at position ${parser.pos}")
        }
        return value
    }

    /** Parses [input] and requires the root value to be a [JsonObject]. */
    public fun parseObject(input: String, maxInputBytes: Int = MAX_INPUT_BYTES): JsonObject {
        val value = parse(input, maxInputBytes)
        return value as? JsonObject
            ?: throw JsonParseException("Expected JSON object at root")
    }

    /** Parses [input] and requires the root value to be a [JsonArray]. */
    public fun parseArray(input: String, maxInputBytes: Int = MAX_INPUT_BYTES): JsonArray {
        val value = parse(input, maxInputBytes)
        return value as? JsonArray
            ?: throw JsonParseException("Expected JSON array at root")
    }

    /** Serializes [value] to compact RFC 8259 JSON, enforcing [MAX_NESTING_DEPTH] = 64. */
    public fun stringify(value: JsonValue): String {
        val sb = StringBuilder()
        writeValue(value, sb, depth = 0)
        return sb.toString()
    }

    internal fun validateNumberToken(raw: String) {
        if (raw.isEmpty() || raw.length > MAX_NUMBER_LENGTH) {
            throw JsonParseException("Invalid JSON number length")
        }
        val parser = Parser(raw)
        parser.parseNumber()
        if (!parser.eof()) {
            throw JsonParseException("Invalid JSON number literal")
        }
    }

    private fun writeValue(value: JsonValue, sb: StringBuilder, depth: Int) {
        when (value) {
            JsonNull -> sb.append("null")
            is JsonBoolean -> sb.append(if (value.value) "true" else "false")
            is JsonNumber -> sb.append(value.raw)
            is JsonString -> writeString(value.value, sb)
            is JsonArray -> {
                val nextDepth = depth + 1
                if (nextDepth > MAX_NESTING_DEPTH) {
                    throw JsonParseException("JSON nesting depth exceeds maximum of $MAX_NESTING_DEPTH")
                }
                sb.append('[')
                for (i in value.elements.indices) {
                    if (i > 0) sb.append(',')
                    writeValue(value.elements[i], sb, nextDepth)
                }
                sb.append(']')
            }
            is JsonObject -> {
                val nextDepth = depth + 1
                if (nextDepth > MAX_NESTING_DEPTH) {
                    throw JsonParseException("JSON nesting depth exceeds maximum of $MAX_NESTING_DEPTH")
                }
                sb.append('{')
                var first = true
                for ((k, v) in value.fields) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(k, sb)
                    sb.append(':')
                    writeValue(v, sb, nextDepth)
                }
                sb.append('}')
            }
        }
    }

    private fun writeString(text: String, sb: StringBuilder) {
        sb.append('"')
        var i = 0
        while (i < text.length) {
            val c = text[i]
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\b' -> sb.append("\\b")
                c == '\u000C' -> sb.append("\\f")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c.code < 0x20 -> {
                    sb.append("\\u00")
                    val v = c.code
                    sb.append(HEX_LOWER[(v ushr 4) and 0x0f])
                    sb.append(HEX_LOWER[v and 0x0f])
                }
                c.isHighSurrogate() -> {
                    if (i + 1 >= text.length || !text[i + 1].isLowSurrogate()) {
                        throw JsonParseException("Cannot serialize lone high UTF-16 surrogate")
                    }
                    sb.append(c)
                    sb.append(text[i + 1])
                    i++
                }
                c.isLowSurrogate() -> {
                    throw JsonParseException("Cannot serialize lone low UTF-16 surrogate")
                }
                else -> sb.append(c)
            }
            i++
        }
        sb.append('"')
    }

    private const val HEX_LOWER: String = "0123456789abcdef"

    private class Parser(private val src: String) {
        var pos: Int = 0

        fun eof(): Boolean = pos >= src.length

        fun skipWhitespace() {
            while (pos < src.length) {
                when (src[pos]) {
                    ' ', '\t', '\n', '\r' -> pos++
                    else -> return
                }
            }
        }

        fun parseValue(depth: Int): JsonValue {
            if (eof()) throw JsonParseException("Unexpected end of JSON input at position $pos")
            return when (src[pos]) {
                '{' -> parseObject(depth + 1)
                '[' -> parseArray(depth + 1)
                '"' -> JsonString(parseString())
                't' -> parseTrue()
                'f' -> parseFalse()
                'n' -> parseNull()
                '-', in '0'..'9' -> JsonNumber(parseNumber())
                else -> throw JsonParseException("Unexpected token at position $pos")
            }
        }

        private fun parseObject(nextDepth: Int): JsonObject {
            if (nextDepth > MAX_NESTING_DEPTH) {
                throw JsonParseException("JSON nesting depth exceeds maximum of $MAX_NESTING_DEPTH")
            }
            pos++ // consume '{'
            skipWhitespace()
            if (eof()) throw JsonParseException("Unterminated JSON object")
            if (src[pos] == '}') {
                pos++
                return JsonObject(emptyMap())
            }
            val map = LinkedHashMap<String, JsonValue>()
            while (true) {
                skipWhitespace()
                if (eof() || src[pos] != '"') {
                    throw JsonParseException("Expected object key string at position $pos")
                }
                val key = parseString()
                if (map.containsKey(key)) {
                    throw JsonParseException("Duplicate JSON object key")
                }
                skipWhitespace()
                if (eof() || src[pos] != ':') {
                    throw JsonParseException("Expected ':' after object key at position $pos")
                }
                pos++
                skipWhitespace()
                val value = parseValue(nextDepth)
                map[key] = value
                skipWhitespace()
                if (eof()) throw JsonParseException("Unterminated JSON object")
                when (src[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return JsonObject(map)
                    }
                    else -> throw JsonParseException("Expected ',' or '}' in object at position $pos")
                }
            }
        }

        private fun parseArray(nextDepth: Int): JsonArray {
            if (nextDepth > MAX_NESTING_DEPTH) {
                throw JsonParseException("JSON nesting depth exceeds maximum of $MAX_NESTING_DEPTH")
            }
            pos++ // consume '['
            skipWhitespace()
            if (eof()) throw JsonParseException("Unterminated JSON array")
            if (src[pos] == ']') {
                pos++
                return JsonArray(emptyList())
            }
            val list = ArrayList<JsonValue>()
            while (true) {
                skipWhitespace()
                list.add(parseValue(nextDepth))
                skipWhitespace()
                if (eof()) throw JsonParseException("Unterminated JSON array")
                when (src[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return JsonArray(list)
                    }
                    else -> throw JsonParseException("Expected ',' or ']' in array at position $pos")
                }
            }
        }

        private fun parseString(): String {
            pos++ // consume '"'
            val sb = StringBuilder()
            while (pos < src.length) {
                val c = src[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        if (eof()) throw JsonParseException("Unterminated string escape at position $pos")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val unit = parseHex4()
                                val ch = unit.toChar()
                                if (ch.isHighSurrogate()) {
                                    if (pos + 6 > src.length || src[pos] != '\\' || src[pos + 1] != 'u') {
                                        throw JsonParseException("Lone high UTF-16 surrogate escape at position $pos")
                                    }
                                    pos += 2
                                    val lowUnit = parseHex4()
                                    val lowCh = lowUnit.toChar()
                                    if (!lowCh.isLowSurrogate()) {
                                        throw JsonParseException("Invalid UTF-16 surrogate pair at position $pos")
                                    }
                                    sb.append(ch)
                                    sb.append(lowCh)
                                } else if (ch.isLowSurrogate()) {
                                    throw JsonParseException("Lone low UTF-16 surrogate escape at position $pos")
                                } else {
                                    sb.append(ch)
                                }
                            }
                            else -> throw JsonParseException("Invalid escape sequence '\\$esc' at position ${pos - 1}")
                        }
                    }
                    c.code < 0x20 -> {
                        throw JsonParseException("Unescaped control character in JSON string at position ${pos - 1}")
                    }
                    c.isHighSurrogate() -> {
                        if (eof() || !src[pos].isLowSurrogate()) {
                            throw JsonParseException("Lone high UTF-16 surrogate in JSON string at position ${pos - 1}")
                        }
                        sb.append(c)
                        sb.append(src[pos++])
                    }
                    c.isLowSurrogate() -> {
                        throw JsonParseException("Lone low UTF-16 surrogate in JSON string at position ${pos - 1}")
                    }
                    else -> sb.append(c)
                }
            }
            throw JsonParseException("Unterminated JSON string")
        }

        private fun parseHex4(): Int {
            if (pos + 4 > src.length) {
                throw JsonParseException("Truncated \\uXXXX escape at position $pos")
            }
            var acc = 0
            for (k in 0 until 4) {
                val nibble = asciiHexNibble(src[pos++])
                if (nibble < 0) {
                    throw JsonParseException("Invalid non-ASCII hex digit in \\uXXXX escape at position ${pos - 1}")
                }
                acc = (acc shl 4) or nibble
            }
            return acc
        }

        fun parseNumber(): String {
            val start = pos
            if (pos < src.length && src[pos] == '-') {
                pos++
            }
            if (eof()) throw JsonParseException("Invalid JSON number at position $start")
            when (val firstDigit = src[pos]) {
                '0' -> {
                    pos++
                    if (pos < src.length && src[pos] in '0'..'9') {
                        throw JsonParseException("Leading zeros are not permitted in JSON numbers at position $start")
                    }
                }
                in '1'..'9' -> {
                    pos++
                    while (pos < src.length && src[pos] in '0'..'9') {
                        pos++
                    }
                }
                else -> throw JsonParseException("Invalid JSON number starting with '$firstDigit' at position $start")
            }

            if (pos < src.length && src[pos] == '.') {
                pos++
                val fracStart = pos
                while (pos < src.length && src[pos] in '0'..'9') {
                    pos++
                }
                if (pos == fracStart) {
                    throw JsonParseException("Expected digit after decimal point at position $pos")
                }
            }

            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) {
                    pos++
                }
                val expStart = pos
                while (pos < src.length && src[pos] in '0'..'9') {
                    pos++
                }
                if (pos == expStart) {
                    throw JsonParseException("Expected digit in number exponent at position $pos")
                }
            }

            val len = pos - start
            if (len > MAX_NUMBER_LENGTH) {
                throw JsonParseException("JSON number literal exceeds maximum length of $MAX_NUMBER_LENGTH characters")
            }
            return src.substring(start, pos)
        }

        private fun parseTrue(): JsonBoolean {
            expectLiteral("true")
            return JsonBoolean(true)
        }

        private fun parseFalse(): JsonBoolean {
            expectLiteral("false")
            return JsonBoolean(false)
        }

        private fun parseNull(): JsonNull {
            expectLiteral("null")
            return JsonNull
        }

        private fun expectLiteral(expected: String) {
            if (pos + expected.length > src.length || src.substring(pos, pos + expected.length) != expected) {
                throw JsonParseException("Expected '$expected' at position $pos")
            }
            pos += expected.length
        }

        private fun asciiHexNibble(c: Char): Int = when (c) {
            in '0'..'9' -> c.code - '0'.code
            in 'a'..'f' -> c.code - 'a'.code + 10
            in 'A'..'F' -> c.code - 'A'.code + 10
            else -> -1
        }
    }
}
