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
package com.crimsonwall.crimsonblazordecoder.export;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessageType;
import com.crimsonwall.crimsonblazordecoder.regex.RegexConfig;
import com.crimsonwall.crimsonblazordecoder.regex.RegexMatcher;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Writes decoded messages to a file. This class has no UI code, so it works in daemon mode. */
public final class MessageExporter {

    private MessageExporter() {}

    /** Returns the short text that describes a message. */
    public static String summaryOf(BlazorPackMessage message) {
        if (message.getMethod() != null) {
            return "Method: " + message.getMethod();
        }
        if (message.getDecodedData().containsKey("method")) {
            return "Method: " + message.getDecodedData().get("method");
        }
        switch (message.getMessageType()) {
            case PROTOCOL_HANDSHAKE:
                return "Handshake";
            case RENDER_BATCH:
                return "Render Batch";
            case CIRCUIT_START:
                return "Start Circuit";
            case CIRCUIT_CLOSE:
                return "Circuit Close";
            case JS_INTEROP:
                return "JS Interop";
            case ERROR:
                return "Error";
            default:
                break;
        }
        if (message.getRawPayload() != null) {
            String payload = message.getRawPayload();
            if (payload.length() > 50) {
                return payload.substring(0, 50) + "...";
            }
            return payload;
        }
        return "Unknown";
    }

    /**
     * Writes messages to a new file in the temporary directory.
     *
     * @param toExport the messages to write
     * @param format "json", "ndjson" or "html"
     * @param config the regex rules for the findings in the HTML report
     * @return the file path, or null when there are no messages
     * @throws IOException if the file cannot be written
     */
    public static String export(
            List<BlazorPackMessage> toExport, String format, RegexConfig config)
            throws IOException {
        if (toExport.isEmpty()) {
            return null;
        }

        String ext = format.toLowerCase();
        // A new temporary file is readable only by the owner.
        File file =
                java.nio.file.Files.createTempFile("blazor_export_", "." + ext.replaceAll("[^a-z]", ""))
                        .toFile();

        switch (ext) {
            case "ndjson":
                try (OutputStreamWriter writer = new OutputStreamWriter(
                        new FileOutputStream(file), StandardCharsets.UTF_8)) {
                    for (BlazorPackMessage msg : toExport) {
                        writer.write(msg.toPrettyJson().replace("\n", " "));
                        writer.write("\n");
                    }
                }
                break;
            case "html":
                try (OutputStreamWriter writer = new OutputStreamWriter(
                        new FileOutputStream(file), StandardCharsets.UTF_8)) {
                    writer.write(generateHtmlReport(toExport, config));
                }
                break;
            default: // json
                try (OutputStreamWriter writer = new OutputStreamWriter(
                        new FileOutputStream(file), StandardCharsets.UTF_8)) {
                    writer.write("[\n");
                    for (int i = 0; i < toExport.size(); i++) {
                        writer.write(toExport.get(i).toPrettyJson());
                        if (i < toExport.size() - 1) writer.write(",");
                        writer.write("\n");
                    }
                    writer.write("]");
                }
                break;
        }

        return file.getAbsolutePath();
    }

    /** Generate an HTML summary report. */
    private static String generateHtmlReport(
            List<BlazorPackMessage> messages, RegexConfig config) {
        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html><html><head><meta charset='UTF-8'>");
        html.append("<title>Crimson Blazor Decoder Report</title>");
        html.append("<style>body{font-family:sans-serif;margin:20px}");
        html.append("table{border-collapse:collapse;width:100%}");
        html.append("th,td{border:1px solid #ddd;padding:8px;text-align:left}");
        html.append("th{background:#40444c;color:white}");
        html.append(".stats{display:flex;gap:20px;flex-wrap:wrap}");
        html.append(".stat-box{background:#f4f4f4;padding:15px;border-radius:5px;min-width:120px}");
        html.append(".finding{background:#fff3cd;padding:10px;margin:5px 0;border-left:4px solid #ffc107}");
        html.append("</style></head><body>");

        html.append("<h1>Crimson Blazor Decoder Report</h1>");

        // Summary stats
        Map<BlazorPackMessageType, Integer> typeCounts = new LinkedHashMap<>();
        Set<String> methods = new LinkedHashSet<>();
        Set<Integer> channels = new LinkedHashSet<>();
        int markedCount = 0;

        for (BlazorPackMessage msg : messages) {
            typeCounts.merge(msg.getMessageType(), 1, Integer::sum);
            if (msg.getMethod() != null) methods.add(msg.getMethod());
            channels.add(msg.getMessageId());
            if (msg.isMarked()) markedCount++;
        }

        html.append("<div class='stats'>");
        html.append("<div class='stat-box'><strong>Messages:</strong> ").append(messages.size()).append("</div>");
        html.append("<div class='stat-box'><strong>Marked:</strong> ").append(markedCount).append("</div>");
        html.append("<div class='stat-box'><strong>Channels:</strong> ").append(channels.size()).append("</div>");
        html.append("<div class='stat-box'><strong>Unique Methods:</strong> ").append(methods.size()).append("</div>");
        html.append("</div>");

        // Type breakdown
        html.append("<h2>Message Types</h2><table><tr><th>Type</th><th>Count</th></tr>");
        for (Map.Entry<BlazorPackMessageType, Integer> e : typeCounts.entrySet()) {
            html.append("<tr><td>").append(escapeHtml(e.getKey().name()))
                    .append("</td><td>").append(e.getValue()).append("</td></tr>");
        }
        html.append("</table>");

        // Unique methods
        if (!methods.isEmpty()) {
            html.append("<h2>JS Interop Methods</h2><ul>");
            for (String m : methods) {
                html.append("<li>").append(escapeHtml(m)).append("</li>");
            }
            html.append("</ul>");
        }

        // Regex findings — re-run matching on each exported message to avoid
        // index mismatches when the export scope is "marked" or "filtered".
        html.append("<h2>Regex Findings</h2>");
        boolean hasFindings = false;
        for (BlazorPackMessage msg : messages) {
            Set<String> findings = RegexMatcher.findMatches(msg, config);
            if (!findings.isEmpty()) {
                hasFindings = true;
                html.append("<div class='finding'><strong>").append(escapeHtml(String.join(", ", findings)))
                        .append("</strong> &mdash; channel ").append(msg.getMessageId())
                        .append(", ").append(escapeHtml(msg.getMessageType().name()))
                        .append("</div>");
            }
        }
        if (!hasFindings) {
            html.append("<p>No regex findings.</p>");
        }

        // Message table
        html.append("<h2>All Messages</h2><table>");
        html.append("<tr><th>#</th><th>Time</th><th>Type</th><th>Direction</th><th>Summary</th><th>Marked</th></tr>");
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());
        for (int i = 0; i < messages.size(); i++) {
            BlazorPackMessage msg = messages.get(i);
            html.append("<tr>")
                    .append("<td>").append(i + 1).append("</td>")
                    .append("<td>").append(fmt.format(Instant.ofEpochMilli(msg.getTimestamp()))).append("</td>")
                    .append("<td>").append(escapeHtml(msg.getMessageType().name())).append("</td>")
                    .append("<td>").append(msg.isOutgoing() ? "C2S" : "S2C").append("</td>")
                    .append("<td>").append(escapeHtml(summaryOf(msg))).append("</td>")
                    .append("<td>").append(msg.isMarked() ? "&#9733;" : "").append("</td>")
                    .append("</tr>");
        }
        html.append("</table>");

        html.append("</body></html>");
        return html.toString();
    }

    /** Escape special HTML characters to prevent XSS in generated reports. */
    private static String escapeHtml(String text) {
        if (text == null) return "";
        return text.replace("&", "&amp;")
                   .replace("<", "&lt;")
                   .replace(">", "&gt;")
                   .replace("\"", "&quot;")
                   .replace("'", "&#39;");
    }
}
