/*
 * Crimson Blazor Decoder - Blazor Pack Decoder for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonblazordecoder.decoder;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads JSON text into maps and lists. It limits the depth and the number of values.
 *
 * <p>A string that holds JSON becomes a map or a list, when the total depth permits it. A string
 * that is too deep stays a string. The rules can read it in both cases. The reader also accepts
 * single quotes, words without quotes and a comma before a closing bracket.
 */
final class BoundedJsonReader {

    /** The text that replaces the values above the frame limit. */
    static final String VALUES_CUT = MessagePackDecoder.TRUNCATED_PREFIX + "values]";

    /** These fields of a record stay text. The reader keeps them when the budget is empty. */
    private static final Set<String> ENVELOPE = Set.of("type", "target", "invocationId", "error");

    /** A longer number stays text. The conversion of a very long number is slow. */
    private static final int MAX_NUMBER_LENGTH = 40;

    private static final java.util.regex.Pattern NUMBER =
            java.util.regex.Pattern.compile("-?[0-9]++(?:\\.[0-9]++)?(?:[eE][+-]?[0-9]++)?");

    private final String text;
    private final FrameBudget budget;
    private int pos;

    private BoundedJsonReader(String text, FrameBudget budget) {
        this.text = text;
        this.budget = budget;
    }

    /**
     * Reads one JSON object.
     *
     * @throws IOException if the text is not one complete object within the depth limit
     */
    @SuppressWarnings("unchecked")
    static Map<String, Object> readObject(String text, FrameBudget budget) throws IOException {
        Object value = new BoundedJsonReader(text, budget).read(0);
        if (!(value instanceof Map)) {
            throw new IOException("The text is not a JSON object");
        }
        return (Map<String, Object>) value;
    }

    /** Reads one complete value. Text after the value is an error, so no text is lost. */
    private Object read(int depth) throws IOException {
        Object value = value(depth, true);
        if (peek() != 0) {
            throw new IOException("Text follows the JSON value");
        }
        return value;
    }

    /** Skips white space. Returns the next character, or 0 at the end. */
    private char peek() {
        while (pos < text.length() && Character.isWhitespace(text.charAt(pos))) {
            pos++;
        }
        return pos < text.length() ? text.charAt(pos) : 0;
    }

    /**
     * Reads one value. When {@code keep} is false, it moves past the value and returns null. It
     * then makes no new objects for the children.
     */
    private Object value(int depth, boolean keep) throws IOException {
        char c = peek();
        if (c == '{' || c == '[') {
            if (depth >= DecoderUtils.MAX_JSON_DEPTH) {
                throw new IOException("JSON nesting is too deep");
            }
            pos++;
            return c == '{' ? object(depth + 1, keep) : array(depth + 1, keep);
        }
        if (c == '"' || c == '\'') {
            String string = string();
            return keep ? expand(string, budget, depth) : null;
        }
        String word = word();
        return keep ? literal(word) : null;
    }

    private Map<String, Object> object(int depth, boolean keep) throws IOException {
        Map<String, Object> map = keep ? new LinkedHashMap<>() : null;
        boolean cut = false;
        while (peek() != '}') {
            char quote = peek();
            String key = quote == '"' || quote == '\'' ? string() : word();
            if (peek() != ':') {
                throw new IOException("A field has no value");
            }
            pos++;
            char first = peek();
            if (keep && depth == 1 && ENVELOPE.contains(key) && first != '{' && first != '[') {
                Object value =
                        first == '"' || first == '\'' ? string() : literal(word());
                put(map, key, value);
            } else if (keep && !cut && budget.take()) {
                put(map, key, value(depth, true));
            } else {
                cut = keep;
                value(depth, false);
            }
            separator('}');
        }
        pos++;
        if (cut) {
            map.put("crimson-truncated", VALUES_CUT);
        }
        return map;
    }

    /** A second field with the same name must not replace the first one. */
    private static void put(Map<String, Object> map, String key, Object value)
            throws IOException {
        if (map.containsKey(key)) {
            throw new IOException("A field name occurs two times");
        }
        map.put(key, value);
    }

    private List<Object> array(int depth, boolean keep) throws IOException {
        List<Object> list = keep ? new ArrayList<>() : null;
        boolean cut = false;
        while (peek() != ']') {
            if (keep && !cut && budget.take()) {
                list.add(value(depth, true));
            } else {
                cut = keep;
                value(depth, false);
            }
            separator(']');
        }
        pos++;
        if (cut) {
            list.add(VALUES_CUT);
        }
        return list;
    }

    /** Moves past a comma. A closing bracket needs no comma. */
    private void separator(char close) throws IOException {
        char c = peek();
        if (c == ',') {
            pos++;
        } else if (c != close) {
            throw new IOException("The JSON text is not complete");
        }
    }

    private String string() throws IOException {
        char quote = text.charAt(pos++);
        StringBuilder out = new StringBuilder();
        while (pos < text.length()) {
            char c = text.charAt(pos++);
            if (c == quote) {
                return out.toString();
            }
            if (c != '\\') {
                out.append(c);
                continue;
            }
            if (pos >= text.length()) {
                break;
            }
            char escape = text.charAt(pos++);
            switch (escape) {
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> {
                    if (pos + 4 > text.length()) {
                        throw new IOException("A unicode escape is too short");
                    }
                    try {
                        out.append((char) Integer.parseInt(text.substring(pos, pos + 4), 16));
                    } catch (NumberFormatException e) {
                        throw new IOException("A unicode escape is not valid", e);
                    }
                    pos += 4;
                }
                default -> out.append(escape);
            }
        }
        throw new IOException("A string has no end");
    }

    /** Reads a number, a constant or a word without quotes. */
    private String word() throws IOException {
        int start = pos;
        while (pos < text.length()) {
            char c = text.charAt(pos);
            if (Character.isWhitespace(c) || ",:[]{}\"'".indexOf(c) >= 0) {
                break;
            }
            pos++;
        }
        if (pos == start) {
            throw new IOException("A value is missing");
        }
        return text.substring(start, pos);
    }

    private static Object literal(String word) {
        switch (word) {
            case "true":
                return true;
            case "false":
                return false;
            case "null":
                return null;
            default:
                break;
        }
        if (word.length() > MAX_NUMBER_LENGTH || !NUMBER.matcher(word).matches()) {
            return word;
        }
        if (word.indexOf('.') >= 0 || word.indexOf('e') >= 0 || word.indexOf('E') >= 0) {
            return Double.valueOf(word);
        }
        java.math.BigInteger number = new java.math.BigInteger(word);
        if (number.bitLength() < 32) {
            return number.intValue();
        }
        return number.bitLength() < 64 ? (Object) number.longValue() : number;
    }

    /** Reads a string that holds JSON. Returns the string when it is not valid JSON. */
    private static Object expand(String text, FrameBudget budget, int depth) {
        int last = text.length() - 1;
        if (last < 1
                || depth >= DecoderUtils.MAX_JSON_DEPTH
                || !(text.charAt(0) == '[' && text.charAt(last) == ']'
                        || text.charAt(0) == '{' && text.charAt(last) == '}')) {
            return text;
        }
        long mark = budget.mark();
        try {
            return new BoundedJsonReader(text, budget).read(depth);
        } catch (IOException e) {
            budget.restore(mark);
            return text;
        }
    }
}
