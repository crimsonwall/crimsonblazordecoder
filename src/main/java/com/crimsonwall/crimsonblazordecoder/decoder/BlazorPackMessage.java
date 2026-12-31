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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Represents a decoded Blazor Pack message.
 *
 * <p>Blazor Pack is the message format used by Blazor Server for communication between the browser
 * and the server over SignalR WebSockets.
 */
public class BlazorPackMessage {

    private static final int MAX_HEX_DISPLAY = 256;

    /** The maximum length of the data in a JSON text of one message. */
    static final int MAX_JSON_CHARS = 2_000_000;

    /** The number of characters that the rules read from one message of a frame. */
    public static final int MAX_RULE_PART = 5000;

    /** The number of characters that the rules read from one frame. */
    public static final int MAX_RULE_FRAME = 200_000;

    /** The number of parts of one frame. Field names from the server cannot add more. */
    private static final int MAX_RULE_PARTS = 501;

    /** The field that tells the user that a part of the frame was not checked. */
    public static final String NOT_CHECKED_FIELD = "crimsonNotChecked";

    private static final String CUT = "[crimson-truncated]";

    /** The rule texts of a copy that has no decoded data, or null. */
    private RuleInput fixedRuleInput;

    /**
     * The texts that the rules read.
     *
     * @param texts one text for each message of the frame
     * @param cut true when the rules cannot read all the data
     */
    public record RuleInput(List<String> texts, boolean cut) {}

    private BlazorPackMessageType messageType;
    private int messageId;
    private String rawPayload;
    private byte[] rawBytes;
    private Map<String, Object> decodedData;
    private List<String> references;
    private boolean isBinary;
    private long timestamp;
    private boolean outgoing;

    // Persistence fields (feature 1.1, 1.2)
    private int dbId = -1;
    private volatile boolean marked;
    private volatile String notes;

    /** The pretty JSON of a message that came from the database, or null. */
    private String persistedJson;

    // Correlation fields (feature 3.2)
    private String invocationId;
    private String method;

    /**
     * Keys in {@link #decodedData} that contain raw hex/binary payloads and should be excluded from
     * regex matching to avoid false positives (e.g., SA ID numbers matching long hex digit runs).
     */
    private static final java.util.Set<String> RAW_DATA_KEYS =
            java.util.Set.of(
                    "arg_4_1",
                    "arg_4_0",
                    "messagePackData",
                    "rawPayload");

    /** Returns the approximate heap size of this message in bytes. */
    public long estimatedBytes() {
        long size = 512;
        size += rawBytes == null ? 0 : rawBytes.length;
        size += rawPayload == null ? 0 : 2L * rawPayload.length();
        size += persistedJson == null ? 0 : 2L * persistedJson.length();
        if (fixedRuleInput != null) {
            size += sizeOf(fixedRuleInput.texts(), 0);
        }
        return size + sizeOf(decodedData, 0) + sizeOf(references, 0);
    }

    private static long sizeOf(Object value, int depth) {
        if (value instanceof String) {
            return 40 + 2L * ((String) value).length();
        }
        if (value instanceof byte[]) {
            return 16 + ((byte[]) value).length;
        }
        long size = 16;
        if (depth < 40 && value instanceof Map) {
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                size += 32 + sizeOf(entry.getKey(), depth + 1) + sizeOf(entry.getValue(), depth + 1);
            }
        } else if (depth < 40 && value instanceof List) {
            for (Object item : (List<?>) value) {
                size += 8 + sizeOf(item, depth + 1);
            }
        }
        return size;
    }

    /** Constructs an empty message with the current timestamp. */
    public BlazorPackMessage() {
        this.decodedData = new LinkedHashMap<>();
        this.references = new ArrayList<>();
        this.timestamp = System.currentTimeMillis();
    }

    /**
     * Returns the Blazor Pack message type.
     *
     * @return the message type
     */
    public BlazorPackMessageType getMessageType() {
        return messageType;
    }

    /**
     * Sets the Blazor Pack message type.
     *
     * @param messageType the message type to set
     */
    public void setMessageType(BlazorPackMessageType messageType) {
        this.messageType = messageType;
    }

    /**
     * Returns the message ID (typically the WebSocket channel ID).
     *
     * @return the message ID
     */
    public int getMessageId() {
        return messageId;
    }

    /**
     * Sets the message ID.
     *
     * @param messageId the message ID to set
     */
    public void setMessageId(int messageId) {
        this.messageId = messageId;
    }

    /**
     * Returns the raw payload as a string (JSON or Base64).
     *
     * @return the raw payload string, may be null
     */
    public String getRawPayload() {
        return rawPayload;
    }

    /**
     * Sets the raw payload string.
     *
     * @param rawPayload the raw payload string
     */
    public void setRawPayload(String rawPayload) {
        this.rawPayload = rawPayload;
    }

    /**
     * Returns a defensive copy of the raw binary payload.
     *
     * @return a copy of the raw bytes, or null if not set
     */
    public byte[] getRawBytes() {
        return rawBytes != null ? rawBytes.clone() : null;
    }

    /**
     * Sets the raw binary payload (stored as a defensive copy).
     *
     * @param rawBytes the raw bytes to store
     */
    public void setRawBytes(byte[] rawBytes) {
        this.rawBytes = rawBytes != null ? rawBytes.clone() : null;
    }

    /**
     * Returns the decoded data fields as a map.
     *
     * @return the decoded data map
     */
    public Map<String, Object> getDecodedData() {
        return decodedData;
    }

    /**
     * Replaces the decoded data map.
     *
     * @param decodedData the new decoded data map
     */
    public void setDecodedData(Map<String, Object> decodedData) {
        this.decodedData = decodedData;
    }

    /**
     * Adds a decoded field to the message data.
     *
     * @param key the field name
     * @param value the decoded value
     */
    public void addDecodedField(String key, Object value) {
        this.decodedData.put(key, value);
    }

    /** Adds a field and keeps a field that already has the same name. */
    void addUniqueField(String key, Object value) {
        String name = key;
        for (int i = 2; decodedData.containsKey(name); i++) {
            name = key + "_" + i;
        }
        decodedData.put(name, value);
    }

    /** Records why a part of the frame was not checked. */
    void noteNotChecked(String reason) {
        Object old = decodedData.get(NOT_CHECKED_FIELD);
        decodedData.put(NOT_CHECKED_FIELD, old == null ? reason : old + "; " + reason);
    }

    /**
     * Returns a small copy that holds only the data for a rule check and an alert. The store uses
     * it for a queued check of a message that it removed.
     */
    public BlazorPackMessage ruleCopy() {
        BlazorPackMessage copy = new BlazorPackMessage();
        copy.messageType = messageType;
        copy.messageId = messageId;
        copy.timestamp = timestamp;
        copy.outgoing = outgoing;
        copy.fixedRuleInput = ruleInput();
        return copy;
    }

    /**
     * Returns the list of reference strings (e.g., JS dependency names).
     *
     * @return the references list
     */
    public List<String> getReferences() {
        return references;
    }

    /**
     * Replaces the references list.
     *
     * @param references the new references list
     */
    public void setReferences(List<String> references) {
        this.references = references;
    }

    /**
     * Adds a reference string (e.g., a JS dependency name).
     *
     * @param reference the reference to add
     */
    public void addReference(String reference) {
        this.references.add(reference);
    }

    /**
     * Returns whether this message was sent as a binary WebSocket frame.
     *
     * @return {@code true} if binary frame
     */
    public boolean isBinary() {
        return isBinary;
    }

    /**
     * Sets whether this message was sent as a binary frame.
     *
     * @param binary {@code true} for binary frame
     */
    public void setBinary(boolean binary) {
        isBinary = binary;
    }

    /**
     * Returns whether this message was sent from client to server.
     *
     * @return {@code true} if outgoing (client-to-server)
     */
    public boolean isOutgoing() {
        return outgoing;
    }

    /**
     * Sets the direction of this message.
     *
     * @param outgoing {@code true} if outgoing (client-to-server)
     */
    public void setOutgoing(boolean outgoing) {
        this.outgoing = outgoing;
    }

    /**
     * Returns the timestamp when this message was captured.
     *
     * @return the epoch millis timestamp
     */
    public long getTimestamp() {
        return timestamp;
    }

    /**
     * Sets the capture timestamp.
     *
     * @param timestamp the epoch millis timestamp
     */
    public void setTimestamp(long timestamp) {
        this.timestamp = timestamp;
    }

    /**
     * Returns the database row ID for this persisted message.
     *
     * @return the DB row ID, or -1 if not persisted
     */
    public int getDbId() {
        return dbId;
    }

    /**
     * Sets the database row ID.
     *
     * @param dbId the DB row ID
     */
    public void setDbId(int dbId) {
        this.dbId = dbId;
    }

    /**
     * Returns whether this message is marked by the user.
     *
     * @return {@code true} if marked
     */
    public boolean isMarked() {
        return marked;
    }

    /**
     * Sets the marked flag.
     *
     * @param marked {@code true} to mark this message
     */
    public void setMarked(boolean marked) {
        this.marked = marked;
    }

    /**
     * Returns the user notes attached to this message.
     *
     * @return the notes, may be null
     */
    public String getNotes() {
        return notes;
    }

    /**
     * Sets the user notes.
     *
     * @param notes the notes text
     */
    public void setNotes(String notes) {
        this.notes = notes;
    }

    /**
     * Returns the SignalR invocation ID for correlation.
     *
     * @return the invocation ID, or null if not applicable
     */
    public String getInvocationId() {
        return invocationId;
    }

    /**
     * Sets the SignalR invocation ID.
     *
     * @param invocationId the invocation ID
     */
    public void setInvocationId(String invocationId) {
        this.invocationId = invocationId;
    }

    /**
     * Returns the extracted method/target name.
     *
     * @return the method name, or null
     */
    public String getMethod() {
        return method;
    }

    /**
     * Sets the extracted method/target name.
     *
     * @param method the method name
     */
    public void setMethod(String method) {
        this.method = method;
    }

    /**
     * Sets the pretty JSON that the database saved for this message.
     *
     * <p>The database does not save the decoded fields. This text replaces them.
     *
     * @param persistedJson the saved JSON
     */
    public void setPersistedJson(String persistedJson) {
        this.persistedJson = persistedJson;
    }

    /**
     * Converts the decoded message to a pretty-printed JSON string.
     *
     * @return JSON representation of the message
     */
    public String toPrettyJson() {
        if (persistedJson != null) {
            return persistedJson;
        }
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"messageType\": \"").append(messageType).append("\",\n");
        json.append("  \"messageId\": ").append(messageId).append(",\n");
        json.append("  \"timestamp\": ").append(timestamp).append(",\n");
        json.append("  \"isBinary\": ").append(isBinary).append(",\n");

        boolean needComma = false;

        if (!decodedData.isEmpty()) {
            json.append("  \"data\": {\n");
            List<String> keys = new ArrayList<>(decodedData.keySet());
            // The note comes first, so that a cut text still shows it.
            if (keys.remove(NOT_CHECKED_FIELD)) {
                keys.add(0, NOT_CHECKED_FIELD);
            }
            for (int i = 0; i < keys.size(); i++) {
                if (json.length() >= MAX_JSON_CHARS) {
                    json.append("    \"crimson-truncated\": true\n");
                    break;
                }
                String key = keys.get(i);
                appendString(json.append("    "), key, MAX_JSON_CHARS);
                json.append(": ");
                appendJsonValue(json, decodedData.get(key), 4, MAX_JSON_CHARS);
                if (i < keys.size() - 1) {
                    json.append(",");
                }
                json.append("\n");
            }
            json.append("  }");
            needComma = true;
        }

        if (!references.isEmpty()) {
            if (needComma) json.append(",");
            json.append("\n  \"references\": [\n");
            for (int i = 0; i < references.size(); i++) {
                if (json.length() >= 2 * MAX_JSON_CHARS) {
                    appendString(json.append("    "), CUT, Integer.MAX_VALUE);
                    json.append("\n");
                    break;
                }
                appendString(json.append("    "), references.get(i), 2 * MAX_JSON_CHARS);
                if (i < references.size() - 1) {
                    json.append(",");
                }
                json.append("\n");
            }
            json.append("  ]");
            needComma = true;
        }

        if (rawPayload != null && !rawPayload.isEmpty()) {
            if (needComma) json.append(",");
            json.append("\n");
            String truncated =
                    rawPayload.length() > 2048
                            ? rawPayload.substring(0, 2048)
                                    + "... ("
                                    + rawPayload.length()
                                    + " chars)"
                            : rawPayload;
            json.append("  \"rawPayload\": \"")
                    .append(DecoderUtils.escapeJson(truncated))
                    .append("\"");
        } else if (needComma) {
            json.append("\n");
        }

        json.append("\n}");
        return json.toString();
    }

    /**
     * Converts the decoded message to a JSON string suitable for regex matching.
     *
     * <p>Only the structured {@code data} field is included — metadata like {@code timestamp},
     * {@code messageId}, and {@code rawPayload} are excluded to avoid false positives.
     *
     * @return a JSON string containing only decoded, human-readable data fields
     */
    public String toDecodedJson() {
        if (persistedJson != null) {
            return decodedPartOfPersistedJson();
        }
        return decodedJsonOf(decodedData.keySet(), references, MAX_JSON_CHARS);
    }

    private static final java.util.regex.Pattern BATCH_PREFIX =
            java.util.regex.Pattern.compile("^msg[0-9]+_");

    /** A top-level field of the saved data section. Nested fields have a larger indent. */
    private static final java.util.regex.Pattern SAVED_FIELD =
            java.util.regex.Pattern.compile("\n    \"(msg[0-9]+_)?");

    /**
     * Returns the texts that the rules read. Each message of a batched frame has its own text.
     * A frame has one total limit. Short texts stay complete and long texts share the rest.
     */
    public RuleInput ruleInput() {
        if (fixedRuleInput != null) {
            return fixedRuleInput;
        }
        // One more character than the limit shows that a text is too long.
        List<String> parts = toDecodedJsonParts(MAX_RULE_PART + 1);
        int[] sizes = new int[parts.size()];
        for (int i = 0; i < sizes.length; i++) {
            sizes[i] = Math.min(parts.get(i).length(), MAX_RULE_PART);
        }
        java.util.Arrays.sort(sizes);
        int level = MAX_RULE_PART;
        int left = MAX_RULE_FRAME;
        for (int i = 0; i < sizes.length; i++) {
            if ((long) sizes[i] * (sizes.length - i) > left) {
                level = left / (sizes.length - i);
                break;
            }
            left -= sizes[i];
        }
        boolean cut = false;
        List<String> texts = new ArrayList<>(parts.size());
        for (String part : parts) {
            if (part.length() > level) {
                cut = true;
                texts.add(part.substring(0, level));
            } else {
                texts.add(part);
            }
        }
        return new RuleInput(texts, cut);
    }

    /**
     * Returns the decoded JSON in parts. Each message of a batched frame has its own part. The
     * references have their own part.
     *
     * @param limit the length at which a part stops
     * @return the parts, not empty
     */
    private List<String> toDecodedJsonParts(int limit) {
        Map<String, List<String>> groups = new LinkedHashMap<>();
        List<String> parts = new ArrayList<>();
        if (persistedJson != null) {
            String text = decodedPartOfPersistedJson();
            int refs = text.indexOf("\n  \"references\": [");
            String data = refs < 0 ? text : text.substring(0, refs);
            java.util.regex.Matcher field = SAVED_FIELD.matcher(data);
            String group = null;
            int from = 0;
            while (field.find()) {
                if (group != null) {
                    groups.computeIfAbsent(group, k -> new ArrayList<>())
                            .add(data.substring(from, field.start()));
                }
                group = groupName(groups, field.group(1) == null ? "" : field.group(1));
                from = field.start();
            }
            if (group != null) {
                groups.computeIfAbsent(group, k -> new ArrayList<>()).add(data.substring(from));
            }
            groups.values().forEach(fields -> parts.add(String.join("", fields)));
            if (refs >= 0) {
                parts.add(text.substring(refs));
            }
            if (parts.isEmpty()) {
                parts.add(text);
            }
            return parts;
        }
        for (String key : decodedData.keySet()) {
            java.util.regex.Matcher prefix = BATCH_PREFIX.matcher(key);
            String group = groupName(groups, prefix.find() ? prefix.group() : "");
            groups.computeIfAbsent(group, k -> new ArrayList<>()).add(key);
        }
        groups.values().forEach(keys -> parts.add(decodedJsonOf(keys, List.of(), limit)));
        if (!references.isEmpty() || parts.isEmpty()) {
            parts.add(decodedJsonOf(List.of(), references, limit));
        }
        return parts;
    }

    /** Returns the group of a field. Above the part limit, fields go to the first group. */
    private static String groupName(Map<String, List<String>> groups, String name) {
        if (groups.size() < MAX_RULE_PARTS || groups.containsKey(name)) {
            return name;
        }
        return groups.keySet().iterator().next();
    }

    /** Builds the rule input JSON from the given data fields and references. */
    private String decodedJsonOf(
            java.util.Collection<String> keys, List<String> refs, int limit) {
        StringBuilder json = new StringBuilder();
        json.append("{");

        boolean first = true;
        for (String key : keys) {
            Object value = decodedData.get(key);
            if (isRawField(key, value)) {
                continue;
            }
            if (!first) {
                json.append(",");
            }
            first = false;
            if (json.length() >= limit) {
                json.append("\n  \"crimson-truncated\": true");
                break;
            }
            appendString(json.append("\n  "), key, limit);
            json.append(": ");
            appendDecodedJsonValue(json, value, 4, limit);
        }
        boolean hasDataFields = !first;

        if (!refs.isEmpty()) {
            if (hasDataFields) {
                json.append(",");
            }
            json.append("\n  \"references\": [\n");
            for (int i = 0; i < refs.size(); i++) {
                if (json.length() >= limit) {
                    appendString(json.append("    "), CUT, Integer.MAX_VALUE);
                    json.append("\n");
                    break;
                }
                appendString(json.append("    "), refs.get(i), limit);
                if (i < refs.size() - 1) {
                    json.append(",");
                }
                json.append("\n");
            }
            json.append("  ]\n");
        } else if (hasDataFields) {
            json.append("\n");
        }

        json.append("}");
        return json.toString();
    }

    /** Appends a quoted string. A string that passes the limit is cut and gets a marker. */
    private static void appendString(StringBuilder sb, String text, int limit) {
        int room = Math.max(0, limit - sb.length());
        sb.append('"');
        if (text.length() > room) {
            sb.append(DecoderUtils.escapeJson(text.substring(0, room)))
                    .append("... ")
                    .append(CUT);
        } else {
            sb.append(DecoderUtils.escapeJson(text));
        }
        sb.append('"');
    }

    /** Returns the data and references parts of the saved JSON, without raw binary fields. */
    private String decodedPartOfPersistedJson() {
        StringBuilder result = new StringBuilder("{");
        appendSection(result, "\n  \"data\": {", '{', '}');
        appendSection(result, "\n  \"references\": [", '[', ']');
        String text = result.append("\n}").toString();
        return removeRawFields(text);
    }

    /** A long hex text. The decoder makes such a text from binary data. */
    private static final java.util.regex.Pattern HEX_DUMP =
            java.util.regex.Pattern.compile("(?:[0-9a-f]{2}){16,}+");

    /**
     * Returns true for a raw data field that the rules skip, also with a batch prefix. Only a
     * number or a hex dump is raw data. The rules read other values in these fields.
     */
    private static boolean isRawField(String key, Object value) {
        return RAW_DATA_KEYS.contains(key.replaceFirst("^msg[0-9]+_", ""))
                && (value instanceof Number
                        || value instanceof byte[]
                        || value instanceof String text && HEX_DUMP.matcher(text).matches());
    }

    private static final java.util.regex.Pattern RAW_FIELD =
            java.util.regex.Pattern.compile(
                    "\n    \"(?:msg[0-9]+_)?(?:arg_4_1|arg_4_0|messagePackData|rawPayload)\": "
                            + "(?=-?[0-9]|\"(?:[0-9a-f]{2}){16,}+\")");

    /** Removes raw fields from the saved JSON. */
    private static String removeRawFields(String text) {
        java.util.regex.Matcher matcher = RAW_FIELD.matcher(text);
        int from = 0;
        StringBuilder out = new StringBuilder();
        while (matcher.find(from)) {
            out.append(text, from, matcher.start());
            from = skipValue(text, matcher.end());
            if (from < text.length() && text.charAt(from) == ',') {
                from++;
            }
        }
        return out.append(text.substring(from)).toString();
    }

    /** Returns the index after the JSON value that starts at the given index. */
    private static int skipValue(String text, int start) {
        int depth = 0;
        boolean inString = false;
        for (int i = start; i < text.length(); i++) {
            char c = text.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inString = false;
                    if (depth == 0) {
                        return i + 1;
                    }
                }
            } else if (c == '"') {
                inString = true;
            } else if (c == '[' || c == '{') {
                depth++;
            } else if (c == ']' || c == '}') {
                if (depth == 0) {
                    return i;
                }
                if (--depth == 0) {
                    return i + 1;
                }
            } else if (depth == 0 && (c == ',' || c == '\n')) {
                return i;
            }
        }
        return text.length();
    }

    /** Appends one section of the saved JSON. A cut section goes to the end of the text. */
    private void appendSection(StringBuilder out, String header, char open, char close) {
        int start = persistedJson.indexOf(header);
        if (start < 0) {
            return;
        }
        int depth = 0;
        boolean inString = false;
        int end = persistedJson.length();
        for (int i = start + header.length() - 1; i < persistedJson.length(); i++) {
            char c = persistedJson.charAt(i);
            if (inString) {
                if (c == '\\') {
                    i++;
                } else if (c == '"') {
                    inString = false;
                }
            } else if (c == '"') {
                inString = true;
            } else if (c == open) {
                depth++;
            } else if (c == close && --depth == 0) {
                end = i + 1;
                break;
            }
        }
        out.append(persistedJson, start, end);
    }

    /**
     * Appends a JSON value for regex matching, recursing into maps and lists but skipping raw
     * binary data and replacing byte arrays with a placeholder. It stops at the limit.
     */
    private static void appendDecodedJsonValue(
            StringBuilder sb, Object value, int indent, int limit) {
        if (value instanceof byte[]) {
            sb.append("\"[binary data]\"");
        } else if (value instanceof Map<?, ?> map) {
            appendMap(sb, map, indent, limit, true);
        } else if (value instanceof List<?> list) {
            appendList(sb, list, indent, limit, true);
        } else {
            appendScalar(sb, value, limit);
        }
    }

    /** Appends a JSON value for display and export. It stops at the limit. */
    private static void appendJsonValue(StringBuilder sb, Object value, int indent, int limit) {
        if (value instanceof byte[] bytes) {
            sb.append("\"")
                    .append(DecoderUtils.truncateHex(bytes, MAX_HEX_DISPLAY))
                    .append("\"");
        } else if (value instanceof Map<?, ?> map) {
            appendMap(sb, map, indent + 2, limit, false);
        } else if (value instanceof List<?> list) {
            appendList(sb, list, indent + 2, limit, false);
        } else {
            appendScalar(sb, value, limit);
        }
    }

    private static void appendScalar(StringBuilder sb, Object value, int limit) {
        if (value instanceof Number || value instanceof Boolean) {
            sb.append(value);
        } else if (value == null) {
            sb.append("null");
        } else {
            appendString(sb, value.toString(), limit);
        }
    }

    private static void appendMap(
            StringBuilder sb, Map<?, ?> map, int indent, int limit, boolean forRules) {
        sb.append("{");
        boolean first = true;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            if (!first) {
                sb.append(",");
            }
            first = false;
            sb.append("\n").append(" ".repeat(indent));
            if (sb.length() >= limit) {
                sb.append("\"crimson-truncated\": true");
                break;
            }
            appendString(sb, String.valueOf(entry.getKey()), limit);
            sb.append(": ");
            if (forRules) {
                appendDecodedJsonValue(sb, entry.getValue(), indent + 2, limit);
            } else {
                appendJsonValue(sb, entry.getValue(), indent, limit);
            }
        }
        if (!first || !forRules) {
            sb.append("\n").append(" ".repeat(indent - 2));
        }
        sb.append("}");
    }

    private static void appendList(
            StringBuilder sb, List<?> list, int indent, int limit, boolean forRules) {
        sb.append("[");
        boolean first = true;
        for (Object value : list) {
            if (!first) {
                sb.append(",");
            }
            first = false;
            sb.append("\n").append(" ".repeat(indent));
            if (sb.length() >= limit) {
                appendString(sb, CUT, Integer.MAX_VALUE);
                break;
            }
            if (forRules) {
                appendDecodedJsonValue(sb, value, indent + 2, limit);
            } else {
                appendJsonValue(sb, value, indent, limit);
            }
        }
        if (!first || !forRules) {
            sb.append("\n").append(" ".repeat(indent - 2));
        }
        sb.append("]");
    }
}
