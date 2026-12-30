package com.studge.pass.autofill

/**
 * Minimal strict JSON parser for the bundled browser-allowlist assets
 * (work-order A2). Pure Kotlin — no org.json (unavailable on the JVM unit
 * test runtime) and no new dependency — so the exact parsing code runs
 * identically on Android and in [BrowserVerifierTest].
 *
 * Why hand-rolled: the input is a bundled asset whose SHA-256 is pinned
 * ([BrowserVerifier]), so an attacker cannot feed it arbitrary bytes
 * without breaking the pin; the parser's job is correctness and strict
 * schema rejection, not adversarial robustness. It implements the full
 * JSON grammar (objects, arrays, strings with all escapes including
 * unicode escapes, numbers, true/false/null) and rejects: trailing content,
 * duplicate object keys, unescaped control characters, malformed
 * escapes, and any type confusion at the schema layer.
 *
 * Values: objects -> LinkedHashMap<String, Any?>, arrays -> List<Any?>,
 * strings -> String, numbers -> Double, true/false -> Boolean, null -> null.
 */
internal class JsonParser(private val text: String) {

    private var pos = 0

    fun parse(): Any? {
        skipWhitespace()
        val value = parseValue()
        skipWhitespace()
        if (pos != text.length) {
            throw JsonException("trailing content at offset $pos")
        }
        return value
    }

    private fun parseValue(): Any? {
        if (pos >= text.length) throw JsonException("unexpected end of input")
        return when (text[pos]) {
            '{' -> parseObject()
            '[' -> parseArray()
            '"' -> parseString()
            't' -> parseLiteral("true", true)
            'f' -> parseLiteral("false", false)
            'n' -> parseLiteral("null", null)
            else -> parseNumber()
        }
    }

    private fun parseObject(): Map<String, Any?> {
        expect('{')
        val map = LinkedHashMap<String, Any?>()
        skipWhitespace()
        if (peek() == '}') { pos++; return map }
        while (true) {
            skipWhitespace()
            if (peek() != '"') throw JsonException("expected object key at offset $pos")
            val key = parseString()
            if (map.containsKey(key)) throw JsonException("duplicate key '$key'")
            skipWhitespace()
            expect(':')
            skipWhitespace()
            map[key] = parseValue()
            skipWhitespace()
            when (peek()) {
                ',' -> { pos++; continue }
                '}' -> { pos++; return map }
                else -> throw JsonException("expected ',' or '}' at offset $pos")
            }
        }
    }

    private fun parseArray(): List<Any?> {
        expect('[')
        val list = mutableListOf<Any?>()
        skipWhitespace()
        if (peek() == ']') { pos++; return list }
        while (true) {
            skipWhitespace()
            list.add(parseValue())
            skipWhitespace()
            when (peek()) {
                ',' -> { pos++; continue }
                ']' -> { pos++; return list }
                else -> throw JsonException("expected ',' or ']' at offset $pos")
            }
        }
    }

    private fun parseString(): String {
        expect('"')
        val sb = StringBuilder()
        while (true) {
            if (pos >= text.length) throw JsonException("unterminated string")
            val c = text[pos++]
            when (c) {
                '"' -> return sb.toString()
                '\\' -> {
                    if (pos >= text.length) throw JsonException("unterminated escape")
                    when (val esc = text[pos++]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > text.length) throw JsonException("bad unicode escape")
                            val hex = text.substring(pos, pos + 4)
                            val code = hex.toIntOrNull(16)
                                ?: throw JsonException("bad unicode escape '$hex'")
                            sb.append(code.toChar())
                            pos += 4
                        }
                        else -> throw JsonException("bad escape '\\$esc'")
                    }
                }
                else -> {
                    if (c < ' ') throw JsonException("unescaped control character in string")
                    sb.append(c)
                }
            }
        }
    }

    private fun parseNumber(): Double {
        val start = pos
        if (peek() == '-') pos++
        while (pos < text.length && text[pos].isDigit()) pos++
        if (peek() == '.') {
            pos++
            while (pos < text.length && text[pos].isDigit()) pos++
        }
        if (peek() == 'e' || peek() == 'E') {
            pos++
            if (peek() == '+' || peek() == '-') pos++
            while (pos < text.length && text[pos].isDigit()) pos++
        }
        val raw = text.substring(start, pos)
        if (raw.isEmpty() || raw == "-") throw JsonException("bad number at offset $start")
        return raw.toDoubleOrNull() ?: throw JsonException("bad number '$raw'")
    }

    private fun parseLiteral(literal: String, value: Any?): Any? {
        if (!text.startsWith(literal, pos)) {
            throw JsonException("bad literal at offset $pos")
        }
        pos += literal.length
        return value
    }

    private fun skipWhitespace() {
        while (pos < text.length && text[pos] in " \t\n\r") pos++
    }

    private fun peek(): Char =
        if (pos < text.length) text[pos] else throw JsonException("unexpected end of input")

    private fun expect(c: Char) {
        if (peek() != c) throw JsonException("expected '$c' at offset $pos")
        pos++
    }
}

internal class JsonException(message: String) : Exception(message)
