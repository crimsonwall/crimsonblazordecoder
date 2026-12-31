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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Simple MessagePack decoder for Blazor Pack messages.
 *
 * <p>Implements a subset of the MessagePack specification sufficient for decoding Blazor Pack
 * messages.
 *
 * <p>See: https://github.com/msgpack/msgpack/blob/main/spec.md
 */
public class MessagePackDecoder {

    private static final Logger LOGGER = LogManager.getLogger(MessagePackDecoder.class);

    /** Sentinel object to distinguish MessagePack nil (0xc0) from a decode failure. */
    static final Object NULL_SENTINEL = new Object();

    // Safety limits to prevent crashes on malformed data
    private static final int MAX_DEPTH = 16;
    private static final int MAX_COLLECTION_SIZE = 200000;
    private static final int MAX_STRING_LENGTH = 500000; // ~500 KB
    private static final int MAX_BINARY_LENGTH = 500000; // ~500 KB
    static final int MAX_TOP_LEVEL_VALUES = 100; // Max values in decodeAll

    // MessagePack format markers
    private static final int NIL = 0xc0;
    private static final int FALSE = 0xc2;
    private static final int TRUE = 0xc3;

    private static final int BIN8 = 0xc4;
    private static final int BIN16 = 0xc5;
    private static final int BIN32 = 0xc6;

    private static final int EXT8 = 0xc7;
    private static final int EXT16 = 0xc8;
    private static final int EXT32 = 0xc9;

    private static final int FIXEXT1 = 0xd4;
    private static final int FIXEXT2 = 0xd5;
    private static final int FIXEXT4 = 0xd6;
    private static final int FIXEXT8 = 0xd7;
    private static final int FIXEXT16 = 0xd8;

    private static final int STR8 = 0xd9;
    private static final int STR16 = 0xda;
    private static final int STR32 = 0xdb;

    private static final int ARRAY16 = 0xdc;
    private static final int ARRAY32 = 0xdd;

    private static final int MAP16 = 0xde;
    private static final int MAP32 = 0xdf;

    // Integer formats
    private static final int UINT8 = 0xcc;
    private static final int UINT16 = 0xcd;
    private static final int UINT32 = 0xce;
    private static final int UINT64 = 0xcf;
    private static final int INT8 = 0xd0;
    private static final int INT16 = 0xd1;
    private static final int INT32 = 0xd2;
    private static final int INT64 = 0xd3;

    // Float formats
    private static final int FLOAT32 = 0xca;
    private static final int FLOAT64 = 0xcb;

    /**
     * Decode a MessagePack-encoded byte array.
     *
     * @param data The MessagePack-encoded data
     * @return Decoded object (Map, List, String, Number, Boolean, or null)
     */
    public Object decode(byte[] data) {
        try {
            ByteBuffer buffer = ByteBuffer.wrap(data);
            return decodeValue(buffer, 0, new FrameBudget());
        } catch (Exception e) {
            LOGGER.debug("Failed to decode MessagePack: {}", e.getMessage());
            return null;
        }
    }

    /**
     * Decodes all values of one length-prefixed message. An error gives an empty list.
     *
     * @param data the bytes of the message
     * @param budget the value limit of the frame
     */
    List<Object> decodeSequence(byte[] data, FrameBudget budget) {
        List<Object> results = new ArrayList<>();
        try {
            ByteBuffer buffer = ByteBuffer.wrap(data);
            while (buffer.hasRemaining()) {
                // The first value is the message. More values use the budget.
                if (!results.isEmpty() && !budget.take()) {
                    break;
                }
                int posBefore = buffer.position();
                Object value = decodeValue(buffer, 0, budget);
                if (value == null && buffer.position() == posBefore) {
                    budget.noteCut();
                    break;
                }
                results.add(value == NULL_SENTINEL ? null : value);
            }
        } catch (Exception e) {
            LOGGER.debug("Failed to decode MessagePack: {}", e.getMessage());
            return new ArrayList<>();
        }
        return results;
    }

    /**
     * Decode all top-level MessagePack values from a byte array.
     *
     * <p>BlazorPack sends a sequence of MessagePack values: first a prefix value (message
     * type/length), then the actual hub message. This method reads all values and combines them
     * into a single list.
     *
     * <p>If the first value is an extension that errors (e.g., EXT16 with an oversized length),
     * this method will attempt to skip just the prefix bytes and decode the remaining payload. The
     * prefix is typically 1-5 bytes (fixint, uint8, int16, etc.) or an extension header.
     *
     * @param data The MessagePack-encoded data
     * @return List of all decoded top-level values
     */
    public List<Object> decodeAll(byte[] data) {
        return decodeAll(data, new FrameBudget());
    }

    /** Decodes all top-level values within the value limit of the frame. */
    List<Object> decodeAll(byte[] data, FrameBudget budget) {
        budget.startMessage();
        List<Object> results = new ArrayList<>();
        try {
            ByteBuffer buffer = ByteBuffer.wrap(data);
            while (buffer.hasRemaining() && results.size() < MAX_TOP_LEVEL_VALUES) {
                int posBefore = buffer.position();
                Object value = decodeValue(buffer, 0, budget);
                if (value == null && buffer.position() == posBefore) {
                    // No progress made — true decode failure, stop
                    break;
                }
                // Convert sentinel back to null for consumers
                results.add(value == NULL_SENTINEL ? null : value);
            }
            // Bytes that stay unread are not checked.
            if (buffer.hasRemaining()) {
                budget.noteCut();
            }
        } catch (Exception e) {
            LOGGER.debug("Failed to decode MessagePack stream: {}", e.getMessage());
        }

        // Retry when the results don't contain a proper SignalR hub message but look like
        // they came from a misinterpreted BlazorPack prefix byte. Prefix bytes that overlap
        // with multi-byte MessagePack formats (BIN8/16/32, FIXEXT, fixmap, fixarray) cause
        // the decoder to consume extra bytes, producing garbled results.
        if (!hasSignalRHubMessage(results)) {
            LOGGER.debug(
                    "No SignalR hub message found in {} results, attempting prefix skip",
                    results.size());
            List<Object> retry = trySkipPrefix(data, budget);
            if (retry != null && !retry.isEmpty() && hasListElement(retry)) {
                return retry;
            }
        }

        return results;
    }

    private boolean hasListElement(List<Object> values) {
        for (Object v : values) {
            if (v instanceof List) return true;
        }
        return false;
    }

    /**
     * Check if the results contain a proper SignalR hub message — a List whose first element is a
     * number in the range 1-7 (the SignalR message type).
     */
    private boolean hasSignalRHubMessage(List<Object> results) {
        for (Object v : results) {
            if (v instanceof List) {
                List<?> list = (List<?>) v;
                if (!list.isEmpty() && list.get(0) instanceof Number) {
                    int type = ((Number) list.get(0)).intValue();
                    if (type >= 1 && type <= 7) return true;
                }
            }
        }
        return false;
    }

    /**
     * Try to decode by skipping a 1-5 byte prefix. Looks for the first byte that starts a valid
     * MessagePack array (0x90-0x9f), map (0x80-0x8f), or positive fixint followed by array/map.
     *
     * <p>Uses ByteBuffer slicing to avoid copying the remaining data into a new array.
     */
    private List<Object> trySkipPrefix(byte[] data, FrameBudget budget) {
        ByteBuffer wrapped = ByteBuffer.wrap(data);
        for (int skip = 1; skip <= Math.min(5, data.length - 1); skip++) {
            int nextByte = data[skip] & 0xFF;
            if ((nextByte >= 0x90 && nextByte <= 0x9f)
                    || (nextByte >= 0x80 && nextByte <= 0x8f)
                    || (nextByte >= 0x01 && nextByte <= 0x07)
                    || nextByte == 0xdc
                    || nextByte == 0xdd) {

                try {
                    ByteBuffer buffer = wrapped.duplicate();
                    buffer.position(skip);
                    List<Object> results = new ArrayList<>();
                    while (buffer.hasRemaining() && results.size() < MAX_TOP_LEVEL_VALUES) {
                        int posBefore = buffer.position();
                        Object value = decodeValue(buffer, 0, budget);
                        if (value == null && buffer.position() == posBefore) break;
                        results.add(value == NULL_SENTINEL ? null : value);
                    }
                    if (!results.isEmpty()) {
                        List<Object> combined = new ArrayList<>();
                        combined.add(data[0] & 0xFF);
                        combined.addAll(results);
                        return combined;
                    }
                } catch (Exception e) {
                    // Try next skip amount
                }
            }
        }
        return null;
    }

    private Object decodeValue(ByteBuffer buffer, int depth, FrameBudget budget) {
        if (!buffer.hasRemaining()) {
            return null;
        }

        int b = buffer.get() & 0xFF;

        // Positive fixint (0x00 - 0x7f)
        if (b <= 0x7f) {
            return b;
        }

        // Negative fixint (0xe0 - 0xff)
        if (b >= 0xe0) {
            return b - 256;
        }

        // Fixed formats
        if ((b & 0xe0) == 0xa0) {
            // fixstr (0xa0 - 0xbf)
            int length = b & 0x1f;
            return decodeString(buffer, length, budget);
        }

        if ((b & 0xf0) == 0x90) {
            // fixarray (0x90 - 0x9f)
            int size = b & 0x0f;
            return decodeArray(buffer, size, depth + 1, budget);
        }

        if ((b & 0xf0) == 0x80) {
            // fixmap (0x80 - 0x8f)
            int size = b & 0x0f;
            return decodeMap(buffer, size, depth + 1, budget);
        }

        // Variable formats
        switch (b) {
            case NIL:
                return NULL_SENTINEL;
            case FALSE:
                return false;
            case TRUE:
                return true;

            case BIN8:
                return decodeBinary(buffer, readUInt8(buffer), budget);
            case BIN16:
                return decodeBinary(buffer, readUInt16(buffer), budget);
            case BIN32:
                return decodeBinary(buffer, readUInt32(buffer), budget);

            case FLOAT32:
                if (buffer.remaining() < 4) {
                    buffer.position(buffer.limit());
                    return null;
                }
                return buffer.getFloat();

            case FLOAT64:
                if (buffer.remaining() < 8) {
                    buffer.position(buffer.limit());
                    return null;
                }
                return buffer.getDouble();

            case UINT8:
                if (!buffer.hasRemaining()) return null;
                return (int) buffer.get() & 0xFF;
            case UINT16:
                if (buffer.remaining() < 2) {
                    buffer.position(buffer.limit());
                    return null;
                }
                return (int) buffer.getShort() & 0xFFFF;
            case UINT32:
                if (buffer.remaining() < 4) {
                    buffer.position(buffer.limit());
                    return null;
                }
                return Integer.toUnsignedLong(buffer.getInt());
            case UINT64:
                if (buffer.remaining() < 8) {
                    buffer.position(buffer.limit());
                    return null;
                }
                long unsigned = buffer.getLong();
                return unsigned >= 0
                        ? (Object) unsigned
                        : new java.math.BigInteger(Long.toUnsignedString(unsigned));
            case INT8:
                if (!buffer.hasRemaining()) return null;
                return (int) buffer.get();
            case INT16:
                if (buffer.remaining() < 2) {
                    buffer.position(buffer.limit());
                    return null;
                }
                return (int) buffer.getShort();
            case INT32:
                if (buffer.remaining() < 4) {
                    buffer.position(buffer.limit());
                    return null;
                }
                return buffer.getInt();
            case INT64:
                if (buffer.remaining() < 8) {
                    buffer.position(buffer.limit());
                    return null;
                }
                return buffer.getLong();

            case EXT8:
                return decodeExtension(buffer, readUInt8(buffer), budget);
            case EXT16:
                return decodeExtension(buffer, readUInt16(buffer), budget);
            case EXT32:
                return decodeExtension(buffer, readUInt32(buffer), budget);

            case FIXEXT1:
                return decodeExtension(buffer, 1, budget);
            case FIXEXT2:
                return decodeExtension(buffer, 2, budget);
            case FIXEXT4:
                return decodeExtension(buffer, 4, budget);
            case FIXEXT8:
                return decodeExtension(buffer, 8, budget);
            case FIXEXT16:
                return decodeExtension(buffer, 16, budget);

            case STR8:
                return decodeString(buffer, readUInt8(buffer), budget);
            case STR16:
                return decodeString(buffer, readUInt16(buffer), budget);
            case STR32:
                return decodeString(buffer, readUInt32(buffer), budget);

            case ARRAY16:
                return decodeArray(buffer, readUInt16(buffer), depth + 1, budget);
            case ARRAY32:
                return decodeArray(buffer, readUInt32(buffer), depth + 1, budget);

            case MAP16:
                return decodeMap(buffer, readUInt16(buffer), depth + 1, budget);
            case MAP32:
                return decodeMap(buffer, readUInt32(buffer), depth + 1, budget);

            default:
                LOGGER.warn("Unknown MessagePack format: 0x{}", Integer.toHexString(b));
                return null;
        }
    }

    /** The start of the text that replaces a value that is too large or cut. */
    static final String TRUNCATED_PREFIX = "[crimson-truncated ";

    /** The text that replaces values below the depth limit. */
    private static final String DEPTH_CUT = TRUNCATED_PREFIX + "depth]";

    private static String truncatedMarker(int length) {
        return TRUNCATED_PREFIX + length + " bytes]";
    }

    /** Moves past a value that is not read, so the next value starts at the right place. */
    private static void skip(ByteBuffer buffer, int length) {
        buffer.position(buffer.position() + Math.min(length, buffer.remaining()));
    }

    /** Moves past one complete value. It uses a counter, not recursion. */
    private void skipValue(ByteBuffer buffer) {
        long pending = 1;
        while (pending > 0 && buffer.hasRemaining()) {
            pending--;
            int b = buffer.get() & 0xFF;
            if ((b & 0xe0) == 0xa0) {
                skip(buffer, b & 0x1f);
            } else if ((b & 0xf0) == 0x90) {
                pending += b & 0x0f;
            } else if ((b & 0xf0) == 0x80) {
                pending += 2L * (b & 0x0f);
            } else {
                switch (b) {
                    case BIN8, STR8 -> skip(buffer, readUInt8(buffer));
                    case BIN16, STR16 -> skip(buffer, readUInt16(buffer));
                    case BIN32, STR32 -> skip(buffer, readUInt32(buffer));
                    case EXT8 -> skip(buffer, readUInt8(buffer) + 1);
                    case EXT16 -> skip(buffer, readUInt16(buffer) + 1);
                    case EXT32 -> skip(buffer, readUInt32(buffer) + 1);
                    case FIXEXT1 -> skip(buffer, 2);
                    case FIXEXT2 -> skip(buffer, 3);
                    case FIXEXT4 -> skip(buffer, 5);
                    case FIXEXT8 -> skip(buffer, 9);
                    case FIXEXT16 -> skip(buffer, 17);
                    case UINT8, INT8 -> skip(buffer, 1);
                    case UINT16, INT16 -> skip(buffer, 2);
                    case UINT32, INT32, FLOAT32 -> skip(buffer, 4);
                    case UINT64, INT64, FLOAT64 -> skip(buffer, 8);
                    case ARRAY16 -> pending += readUInt16(buffer);
                    case ARRAY32 -> pending += readUInt32(buffer);
                    case MAP16 -> pending += 2L * readUInt16(buffer);
                    case MAP32 -> pending += 2L * readUInt32(buffer);
                    default -> {
                        // Nil, boolean and fixint values have one byte.
                    }
                }
            }
        }
    }

    private String decodeString(ByteBuffer buffer, int length, FrameBudget budget) {
        if (length <= 0) {
            return "";
        }
        if (length > buffer.remaining() || length > MAX_STRING_LENGTH) {
            skip(buffer, length);
            budget.noteCut();
            return truncatedMarker(length);
        }
        byte[] strBytes = new byte[length];
        buffer.get(strBytes);
        return new String(strBytes, StandardCharsets.UTF_8);
    }

    private Object decodeBinary(ByteBuffer buffer, int length, FrameBudget budget) {
        if (length <= 0) {
            return new byte[0];
        }
        if (length > buffer.remaining() || length > MAX_BINARY_LENGTH) {
            skip(buffer, length);
            budget.noteCut();
            return truncatedMarker(length);
        }
        byte[] data = new byte[length];
        buffer.get(data);
        return data;
    }

    private List<Object> decodeArray(ByteBuffer buffer, int size, int depth, FrameBudget budget) {
        List<Object> list = new ArrayList<>(Math.max(0, Math.min(size, 64)));
        // The children are too deep. Skip all of them and keep one marker.
        if (depth > MAX_DEPTH && size > 0) {
            budget.noteCut();
            skipValues(buffer, size);
            list.add(DEPTH_CUT);
            return list;
        }
        int limit = Math.min(size, MAX_COLLECTION_SIZE);
        int i = 0;
        for (; i < limit; i++) {
            if (!buffer.hasRemaining() || !budget.take()) {
                break;
            }
            int posBefore = buffer.position();
            Object value = decodeValue(buffer, depth, budget);
            if (value == null && buffer.position() == posBefore) {
                break; // No progress — true failure
            }
            list.add(value == NULL_SENTINEL ? null : value);
        }
        // Mark the missing items. The marker stops a resend of a cut packet.
        if (i < size) {
            budget.noteCut();
            LOGGER.debug("Array of {} items was cut to {}", size, i);
            list.add(TRUNCATED_PREFIX + (size - i) + " items]");
            skipValues(buffer, (long) size - i);
        }
        return list;
    }

    private Map<String, Object> decodeMap(
            ByteBuffer buffer, int size, int depth, FrameBudget budget) {
        Map<String, Object> map = new LinkedHashMap<>(Math.max(0, Math.min(size, 64)) * 2);
        // The children are too deep. Skip all of them and keep one marker.
        if (depth > MAX_DEPTH && size > 0) {
            budget.noteCut();
            skipValues(buffer, 2L * size);
            map.put("crimson-truncated", DEPTH_CUT);
            return map;
        }
        int limit = Math.min(size, MAX_COLLECTION_SIZE);
        int i = 0;
        for (; i < limit; i++) {
            if (!buffer.hasRemaining() || !budget.take()) {
                break;
            }
            int posBefore = buffer.position();
            Object key = decodeValue(buffer, depth, budget);
            if (key == null && buffer.position() == posBefore) {
                break; // No progress — true failure
            }
            Object value = decodeValue(buffer, depth, budget);
            key = key == NULL_SENTINEL ? null : key;
            value = value == NULL_SENTINEL ? null : value;
            if (key instanceof String) {
                map.put((String) key, value);
            } else if (key != null) {
                map.put(key.toString(), value);
            }
        }
        // Mark the missing entries. The marker stops a resend of a cut packet.
        if (i < size) {
            budget.noteCut();
            LOGGER.debug("Map of {} entries was cut to {}", size, i);
            map.put("crimson-truncated", TRUNCATED_PREFIX + (size - i) + " entries]");
            skipValues(buffer, 2L * (size - i));
        }
        return map;
    }

    /** Moves past a number of complete values. */
    private void skipValues(ByteBuffer buffer, long count) {
        for (long i = 0; i < count && buffer.hasRemaining(); i++) {
            skipValue(buffer);
        }
    }

    /**
     * Decodes an extension: one type byte, then the data. The length does not count the type byte.
     * The result keeps both, so that a resend gives the same bytes.
     */
    private Map<String, Object> decodeExtension(
            ByteBuffer buffer, int length, FrameBudget budget) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (!buffer.hasRemaining()) {
            result.put("error", "Insufficient data for extension type");
            return result;
        }
        int type = buffer.get();
        result.put("$ext", type);
        if (length < 0 || length > buffer.remaining() || length > MAX_BINARY_LENGTH) {
            skip(buffer, Math.max(0, length));
            budget.noteCut();
            result.put("$hex", truncatedMarker(length));
            return result;
        }
        byte[] data = new byte[length];
        buffer.get(data);
        result.put("$hex", DecoderUtils.bytesToHex(data));
        return result;
    }

    private int readUInt8(ByteBuffer buffer) {
        if (!buffer.hasRemaining()) {
            return 0;
        }
        return buffer.get() & 0xFF;
    }

    private int readUInt16(ByteBuffer buffer) {
        if (buffer.remaining() < 2) {
            buffer.position(buffer.limit());
            return 0;
        }
        return buffer.getShort() & 0xFFFF;
    }

    private int readUInt32(ByteBuffer buffer) {
        if (buffer.remaining() < 4) {
            buffer.position(buffer.limit());
            return 0;
        }
        int value = buffer.getInt();
        // Treat negative values (high bit set) as too large
        if (value < 0) {
            LOGGER.warn("UInt32 value too large, capping to max binary length");
            return MAX_BINARY_LENGTH;
        }
        return value;
    }

    /**
     * Converts a decoded MessagePack object to a JSON-like string representation.
     *
     * <p>byte[] values are encoded using the {"$bin": "hexstring"} format so they round-trip
     * correctly through JSON. This format is recognized by {@link
     * BlazorPackEncoder#parseJson}.
     *
     * <p>List values that appear to be Blazor serializations of JSON strings (arrays containing
     * only primitive types and maps) are encoded as JSON strings using the {"$json": "..."}
     * format. This prevents them from being round-tripped as actual arrays and preserves the
     * original string representation.
     *
     * @param obj the decoded object (Map, List, String, Number, Boolean, byte[], or null)
     * @return a JSON-formatted string representation
     */
    public String toJsonString(Object obj) {
        return toJsonString(obj, DecoderUtils.MAX_PAYLOAD_SIZE);
    }

    /**
     * Writes a value with a length limit. A cut text is not valid JSON, so a resend refuses it.
     */
    String toJsonString(Object obj, int limit) {
        StringBuilder out = new StringBuilder();
        write(out, obj, limit);
        if (out.length() <= limit) {
            return out.toString();
        }
        return out.substring(0, limit) + "... " + TRUNCATED_PREFIX + "output]";
    }

    private void write(StringBuilder out, Object obj, int limit) {
        // Stop as soon as the text is too long.
        if (out.length() > limit) {
            return;
        }
        int room = limit - out.length() + 1;
        if (obj == null) {
            out.append("null");
        } else if (obj instanceof String text) {
            writeString(out, text, room);
        } else if (obj instanceof Number || obj instanceof Boolean) {
            out.append(obj);
        } else if (obj instanceof Map) {
            writeMap(out, (Map<?, ?>) obj, limit);
        } else if (obj instanceof List) {
            writeList(out, (List<?>) obj, limit);
        } else if (obj instanceof byte[] bytes) {
            // Use {"$bin": "hexstring"} format for binary data so it round-trips correctly
            byte[] part =
                    bytes.length > room ? java.util.Arrays.copyOf(bytes, room) : bytes;
            out.append("{\"$bin\":\"").append(DecoderUtils.bytesToHex(part)).append("\"}");
        } else {
            writeString(out, obj.toString(), room);
        }
    }

    private static void writeString(StringBuilder out, String text, int room) {
        String part = text.length() > room ? text.substring(0, room) : text;
        out.append('"').append(DecoderUtils.escapeJson(part)).append('"');
    }

    /** A key that the encoder reads as a tag, with any number of escape signs. */
    private static final java.util.regex.Pattern TAG_KEY =
            java.util.regex.Pattern.compile("\\$+(bin|json|ext|hex)");

    /** Returns true for the typed value that {@link #decodeExtension} makes. */
    private static boolean isExtension(Map<?, ?> map) {
        return map.size() == 2
                && map.get("$ext") instanceof Integer
                && map.get("$hex") instanceof String;
    }

    private void writeMap(StringBuilder out, Map<?, ?> map, int limit) {
        // An application map can use a tag name. Add one sign, so the encoder keeps the map.
        boolean escape = map.size() <= 2 && !isExtension(map);
        out.append('{');
        boolean first = true;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (out.length() > limit) {
                return;
            }
            if (!first) {
                out.append(", ");
            }
            first = false;
            String key = String.valueOf(entry.getKey());
            if (escape && TAG_KEY.matcher(key).matches()) {
                key = "$" + key;
            }
            writeString(out, key, limit - out.length() + 1);
            out.append(": ");
            write(out, entry.getValue(), limit);
        }
        out.append('}');
    }

    private void writeList(StringBuilder out, List<?> list, int limit) {
        out.append('[');
        boolean first = true;
        for (Object item : list) {
            if (out.length() > limit) {
                return;
            }
            if (!first) {
                out.append(", ");
            }
            first = false;
            write(out, item, limit);
        }
        out.append(']');
    }
}
