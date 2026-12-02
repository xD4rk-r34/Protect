package ua.mcprotect.obfuscator;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Small strict JSON reader used for Minecraft metadata, avoiding a framework-specific parser. */
final class MiniJson {
    private final String source;
    private int index;

    private MiniJson(String source) {
        this.source = source;
    }

    static Object parse(String source) {
        MiniJson parser = new MiniJson(source);
        Object value = parser.readValue();
        parser.skipWhitespace();
        if (parser.index != source.length()) {
            throw parser.error("Trailing data after JSON value");
        }
        return value;
    }

    private Object readValue() {
        skipWhitespace();
        if (index >= source.length()) {
            throw error("Unexpected end of JSON");
        }
        return switch (source.charAt(index)) {
            case '{' -> readObject();
            case '[' -> readArray();
            case '"' -> readString();
            case 't' -> readLiteral("true", Boolean.TRUE);
            case 'f' -> readLiteral("false", Boolean.FALSE);
            case 'n' -> readLiteral("null", null);
            default -> readNumber();
        };
    }

    private Map<String, Object> readObject() {
        expect('{');
        skipWhitespace();
        Map<String, Object> result = new LinkedHashMap<>();
        if (take('}')) {
            return result;
        }
        while (true) {
            skipWhitespace();
            if (index >= source.length() || source.charAt(index) != '"') {
                throw error("Expected an object key");
            }
            String key = readString();
            skipWhitespace();
            expect(':');
            Object value = readValue();
            if (result.containsKey(key)) {
                throw error("Duplicate object key: " + key);
            }
            result.put(key, value);
            skipWhitespace();
            if (take('}')) {
                return result;
            }
            expect(',');
        }
    }

    private List<Object> readArray() {
        expect('[');
        skipWhitespace();
        List<Object> result = new ArrayList<>();
        if (take(']')) {
            return result;
        }
        while (true) {
            result.add(readValue());
            skipWhitespace();
            if (take(']')) {
                return result;
            }
            expect(',');
        }
    }

    private String readString() {
        expect('"');
        StringBuilder result = new StringBuilder();
        while (index < source.length()) {
            char ch = source.charAt(index++);
            if (ch == '"') {
                return result.toString();
            }
            if (ch < 0x20) {
                throw error("Control character in JSON string");
            }
            if (ch != '\\') {
                result.append(ch);
                continue;
            }
            if (index >= source.length()) {
                throw error("Incomplete JSON escape");
            }
            char escaped = source.charAt(index++);
            switch (escaped) {
                case '"', '\\', '/' -> result.append(escaped);
                case 'b' -> result.append('\b');
                case 'f' -> result.append('\f');
                case 'n' -> result.append('\n');
                case 'r' -> result.append('\r');
                case 't' -> result.append('\t');
                case 'u' -> result.append(readUnicodeEscape());
                default -> throw error("Invalid JSON escape: " + escaped);
            }
        }
        throw error("Unterminated JSON string");
    }

    private char readUnicodeEscape() {
        if (index + 4 > source.length()) {
            throw error("Incomplete Unicode escape");
        }
        int value = 0;
        for (int i = 0; i < 4; i++) {
            int digit = Character.digit(source.charAt(index++), 16);
            if (digit < 0) {
                throw error("Invalid Unicode escape");
            }
            value = (value << 4) | digit;
        }
        return (char) value;
    }

    private Object readNumber() {
        int start = index;
        take('-');
        if (take('0')) {
            // A leading zero is the entire integer part.
        } else {
            readDigits();
        }
        if (take('.')) {
            readDigits();
        }
        if (take('e') || take('E')) {
            if (!take('+')) {
                take('-');
            }
            readDigits();
        }
        if (start == index) {
            throw error("Expected a JSON value");
        }
        return source.substring(start, index);
    }

    private void readDigits() {
        int start = index;
        while (index < source.length() && Character.isDigit(source.charAt(index))) {
            index++;
        }
        if (start == index) {
            throw error("Expected a digit");
        }
    }

    private Object readLiteral(String token, Object value) {
        if (!source.startsWith(token, index)) {
            throw error("Invalid JSON token");
        }
        index += token.length();
        return value;
    }

    private void skipWhitespace() {
        while (index < source.length()) {
            char ch = source.charAt(index);
            if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') {
                return;
            }
            index++;
        }
    }

    private boolean take(char expected) {
        if (index < source.length() && source.charAt(index) == expected) {
            index++;
            return true;
        }
        return false;
    }

    private void expect(char expected) {
        if (!take(expected)) {
            throw error("Expected '" + expected + "'");
        }
    }

    private IllegalArgumentException error(String message) {
        return new IllegalArgumentException(message + " at character " + index);
    }
}
