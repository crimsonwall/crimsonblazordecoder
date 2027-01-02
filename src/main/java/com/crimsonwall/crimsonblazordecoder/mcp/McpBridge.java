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
package com.crimsonwall.crimsonblazordecoder.mcp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import net.sf.json.JSON;
import net.sf.json.JSONObject;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.mcp.McpTool;
import org.zaproxy.addon.mcp.McpToolException;
import org.zaproxy.addon.mcp.McpToolRegistry;
import org.zaproxy.addon.mcp.McpToolResult;
import org.zaproxy.zap.extension.api.API;
import org.zaproxy.zap.extension.api.ApiImplementor;

/**
 * Registers the tools of this add-on with the MCP add-on.
 *
 * <p>Do not change this file here. It is a copy of crimsonassist/template/McpBridge.java.tmpl.
 */
final class McpBridge {

    /** The work of one tool. */
    interface Body {
        String run(Map<String, String> args) throws Exception;
    }

    private static final int MAX_RESULT = 20_000;

    private static final Pattern JWT =
            Pattern.compile(
                    "eyJ[A-Za-z0-9_-]{4,4000}\\.[A-Za-z0-9_-]{2,8000}\\.[A-Za-z0-9_-]{0,4000}");
    private static final Pattern HEADER =
            Pattern.compile(
                    "(?i)(?:(?<![A-Za-z])|(?<=\\\\[rn]))"
                            + "(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)"
                            + "(\\s{0,4}:\\s{0,4})[^\\r\\n\"\\\\]{1,8000}");
    private static final Pattern JSON_HEADER =
            Pattern.compile(
                    "(?i)(\"(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)"
                            + "\"\\s{0,4}:\\s{0,4}\")(?:[^\"\\\\]|\\\\.){1,8000}");
    private static final Pattern BEARER =
            Pattern.compile("(?i)\\b(bearer|basic)\\s{1,4}[A-Za-z0-9._~+/=-]{6,8000}");
    private static final Pattern SECRET_FIELD =
            Pattern.compile(
                    "(?i)([\"']?[A-Za-z_-]{0,30}(?:password|passwd|secret|token|api_?key|session)"
                            + "[A-Za-z_-]{0,30}[\"']?\\s{0,4}[:=]\\s{0,4}[\"']?)[^\"'&,;\\s}]{4,4000}");
    private static final Pattern EMAIL =
            Pattern.compile("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\\.[A-Za-z]{2,24}");

    private final McpToolRegistry registry;
    private final String plugin;
    private final List<String> names = new ArrayList<>();

    McpBridge(McpToolRegistry registry, String plugin) {
        this.registry = registry;
        this.plugin = plugin;
    }

    /**
     * Registers one tool with the name crimson_[plugin]_[verb].
     *
     * @param appliesWhen the feature that makes the tool useful, or empty text
     * @param risk read-only, sends-traffic or changes-state
     * @param params parameter name to description
     */
    void add(
            String verb,
            String description,
            String appliesWhen,
            String risk,
            Map<String, String> params,
            List<String> required,
            Body body) {
        String name = "crimson_" + plugin + "_" + verb;
        String text =
                description
                        + (appliesWhen.isEmpty() ? "" : "\nApplies when: " + appliesWhen)
                        + "\nRisk: "
                        + risk;
        Map<String, McpTool.InputSchema.PropertyDef> schema = new LinkedHashMap<>();
        params.forEach((k, v) -> schema.put(k, McpTool.InputSchema.PropertyDef.ofString(v)));
        registry.registerTool(
                new McpTool() {
                    @Override
                    public String getName() {
                        return name;
                    }

                    @Override
                    public String getDescription() {
                        return text;
                    }

                    @Override
                    public InputSchema getInputSchema() {
                        return new InputSchema(schema, required);
                    }

                    @Override
                    public McpToolResult execute(ToolArguments arguments) throws McpToolException {
                        try {
                            // Every result is redacted before it leaves the add-on.
                            return McpToolResult.success(redact(body.run(arguments.strings())));
                        } catch (Exception e) {
                            throw new McpToolException(redact(String.valueOf(e.getMessage())), e);
                        }
                    }
                });
        names.add(name);
    }

    void removeAll() {
        names.forEach(registry::unregisterTool);
        names.clear();
    }

    /** Hides secrets and cuts a long result. */
    static String redact(String text) {
        String out = JWT.matcher(text).replaceAll("<token>");
        out = HEADER.matcher(out).replaceAll("$1$2<redacted>");
        out = JSON_HEADER.matcher(out).replaceAll("$1<redacted>");
        out = BEARER.matcher(out).replaceAll("$1 <redacted>");
        out = SECRET_FIELD.matcher(out).replaceAll("$1<redacted>");
        out = EMAIL.matcher(out).replaceAll("<email>");
        return out.length() > MAX_RESULT ? out.substring(0, MAX_RESULT) + "\n<cut>" : out;
    }

    private static ApiImplementor api(String prefix) {
        ApiImplementor implementor = API.getInstance().getImplementors().get(prefix);
        if (implementor == null) {
            throw new IllegalStateException("The API " + prefix + " is not loaded");
        }
        return implementor;
    }

    private static JSONObject params(Map<String, String> values) {
        JSONObject out = new JSONObject();
        values.forEach(
                (k, v) -> {
                    if (v != null && !v.isEmpty()) {
                        out.element(k, v);
                    }
                });
        return out;
    }

    /** Reads a view of the ZAP API of this add-on, in the same process. */
    static String view(String prefix, String name, Map<String, String> values) throws Exception {
        JSON json = api(prefix).handleApiView(name, params(values)).toJSON();
        return json.toString();
    }

    /** Runs an action of the ZAP API of this add-on, in the same process. */
    static String action(String prefix, String name, Map<String, String> values) throws Exception {
        JSON json = api(prefix).handleApiAction(name, params(values)).toJSON();
        return json.toString();
    }

    /** Returns a history record. */
    static HttpMessage history(String id) throws Exception {
        if (id == null || !id.matches("\\d{1,9}")) {
            throw new IllegalArgumentException("history_id must be a number");
        }
        return new HistoryReference(Integer.parseInt(id)).getHttpMessage();
    }

    /** A tool that sends traffic must call this first. */
    static String requireScope(String url) {
        if (url == null || !Model.getSingleton().getSession().isInScope(url)) {
            throw new IllegalArgumentException("The URL is not in scope: " + url);
        }
        return url;
    }
}
