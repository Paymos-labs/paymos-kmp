package io.paymos.kmp

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PaymosJsonTest {

    @Test
    fun parsesAndSerializesAllRfc8259TypesAndUnicodeSurrogatePairs() {
        val raw = """{"str":"hello \"world\" \n \u0041 \uD83D\uDE80","num":1700000000,"dec":-10.50e+2,"ok":true,"no":false,"nil":null,"arr":[1,{"k":"v"}]}"""
        val parsed = PaymosJson.parseObject(raw)

        assertEquals("hello \"world\" \n A \uD83D\uDE80", parsed.stringOrNull("str"))
        assertEquals(1700000000L, parsed.longOrNull("num"))
        assertEquals("-10.50e+2", parsed.numberOrNull("dec")?.raw)
        assertEquals(true, parsed.booleanOrNull("ok"))
        assertEquals(false, parsed.booleanOrNull("no"))
        assertEquals(JsonNull, parsed["nil"])
        assertEquals(JsonString("v"), (parsed.arrayOrNull("arr")?.get(1) as JsonObject)["k"])

        val roundTripped = PaymosJson.parseObject(PaymosJson.stringify(parsed))
        assertEquals(parsed, roundTripped)
    }

    @Test
    fun rejectsDuplicateKeys() {
        assertFailsWith<JsonParseException> {
            PaymosJson.parse("""{"a":1,"a":2}""")
        }
        assertFailsWith<JsonParseException> {
            PaymosJson.parse("""{"a":1,"\u0061":2}""")
        }
    }

    @Test
    fun rejectsTrailingDataAndTrailingCommas() {
        assertFailsWith<JsonParseException> { PaymosJson.parse("""{"a":1} trailing""") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("""{"a":1}{}""") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("""{"a":1,}""") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("""[1,2,]""") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("   ") }
    }

    @Test
    fun rejectsInvalidNumberGrammarAndOverlongNumbers() {
        val badNumbers = listOf("01", "-01", "00", "+1", "1.", ".5", "1e", "1e+", "NaN", "Infinity", "-Infinity")
        for (bad in badNumbers) {
            assertFailsWith<JsonParseException>("Expected rejection for number '$bad'") {
                PaymosJson.parse(bad)
            }
            assertFailsWith<JsonParseException>("Expected JsonNumber ctor rejection for '$bad'") {
                JsonNumber(bad)
            }
        }

        // Exact 128-char number allowed, 129-char number rejected
        val maxNum = "1" + "0".repeat(127)
        assertEquals(maxNum, (PaymosJson.parse(maxNum) as JsonNumber).raw)
        assertFailsWith<JsonParseException> {
            PaymosJson.parse("1" + "0".repeat(128))
        }
    }

    @Test
    fun rejectsUnescapedControlCharsNonAsciiHexAndLoneSurrogates() {
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"line1\nline2\"") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"null\u0000byte\"") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"tab\tchar\"") }
        // Non-ASCII digit inside \uXXXX (Arabic-Indic digit ٠ U+0660)
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"\\u004\u0660\"") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"\\u00GG\"") }
        // Lone escaped high surrogate
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"\\uD83D\"") }
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"\\uD83Dabc\"") }
        // Lone escaped low surrogate
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"\\uDE80\"") }
        // Reversed surrogate pair
        assertFailsWith<JsonParseException> { PaymosJson.parse("\"\\uDE80\\uD83D\"") }
        // Raw lone surrogates (constructed at runtime so UTF-8 JS compilation preserves exact UTF-16 code units)
        val rawHighSurrogate = charArrayOf('"', 0xD83D.toChar(), '"').concatToString()
        val rawLowSurrogate = charArrayOf('"', 0xDE80.toChar(), '"').concatToString()
        assertFailsWith<JsonParseException> { PaymosJson.parse(rawHighSurrogate) }
        assertFailsWith<JsonParseException> { PaymosJson.parse(rawLowSurrogate) }
    }

    @Test
    fun enforcesMaxNestingDepth64AndMaxInputSize1MiBAndConfigurableLimit() {
        val ok64 = "[".repeat(64) + "1" + "]".repeat(64)
        val parsed64 = PaymosJson.parse(ok64)
        assertTrue(parsed64 is JsonArray)
        // M2: stringify must symmetrically allow depth 64 with scalar leaf
        assertEquals(ok64, PaymosJson.stringify(parsed64))

        val bad65 = "[".repeat(65) + "]".repeat(65)
        assertFailsWith<JsonParseException> {
            PaymosJson.parse(bad65)
        }

        // M2: stringify must reject depth 65 container
        var deep65: JsonValue = JsonArray(emptyList())
        repeat(64) {
            deep65 = JsonArray(listOf(deep65))
        }
        assertFailsWith<JsonParseException> {
            PaymosJson.stringify(deep65)
        }

        val oversized = "\"" + "a".repeat(PaymosJson.MAX_INPUT_BYTES) + "\""
        assertFailsWith<JsonParseException> {
            PaymosJson.parse(oversized)
        }

        // H2: configurable maxInputBytes permits >1 MiB when explicitly raised
        val payload1_2MiB = """{"blob":"${"x".repeat(1_200_000)}"}"""
        assertFailsWith<JsonParseException> {
            PaymosJson.parseObject(payload1_2MiB)
        }
        val parsedLarge = PaymosJson.parseObject(payload1_2MiB, maxInputBytes = 2_097_152)
        assertEquals(1_200_000, parsedLarge.stringOrNull("blob")?.length)

        assertFailsWith<IllegalArgumentException> {
            PaymosJson.parse("{}", maxInputBytes = 0)
        }
    }

    @Test
    fun jsonObjectAndArrayCollectionsAreStrictlyReadOnlyAndDefensivelyCopied() {
        val srcMap = linkedMapOf<String, JsonValue>("k" to JsonString("v"))
        val obj = JsonObject(srcMap)
        srcMap["k2"] = JsonString("mutated")
        assertEquals(1, obj.size)
        assertTrue(obj.fields !is MutableMap<*, *>)

        val srcList = mutableListOf<JsonValue>(JsonNumber(1))
        val arr = JsonArray(srcList)
        srcList.add(JsonNumber(2))
        assertEquals(1, arr.size)
        assertTrue(arr.elements !is MutableList<*>)
    }
}
