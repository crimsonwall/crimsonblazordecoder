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
package com.crimsonwall.crimsonblazordecoder.api;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;
import com.crimsonwall.crimsonblazordecoder.ExtensionCrimsonBlazorDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;

/**
 * ZAP API implementor for the Crimson Blazor Decoder add-on.
 *
 * <p>Provides views for reading decoded messages and findings, and actions for clearing and
 * exporting. Enables headless/CI/CD usage where scripts can pull decoded findings via the
 * ZAP API without the GUI.
 */
public class CrimsonBlazorDecoderAPI extends ApiImplementor {

    private static final Logger LOGGER = LogManager.getLogger(CrimsonBlazorDecoderAPI.class);

    private static final String PREFIX = "crimsonblazordecoder";

    // View names
    private static final String VIEW_MESSAGES = "messages";
    private static final String VIEW_MESSAGE = "message";
    private static final String VIEW_MESSAGE_COUNT = "messageCount";
    private static final String VIEW_REGEX_FINDINGS = "regexFindings";

    // Action names
    private static final String ACTION_CLEAR = "clearMessages";
    private static final String ACTION_EXPORT = "exportMessages";

    private final ExtensionCrimsonBlazorDecoder extension;

    /**
     * Creates the API implementor.
     *
     * @param extension the parent extension
     */
    public CrimsonBlazorDecoderAPI(ExtensionCrimsonBlazorDecoder extension) {
        this.extension = extension;

        // Register views
        addApiView(new ApiView(VIEW_MESSAGES, new String[] {"offset", "count"}));
        addApiView(new ApiView(VIEW_MESSAGE, new String[] {"id"}));
        addApiView(new ApiView(VIEW_MESSAGE_COUNT));
        addApiView(new ApiView(VIEW_REGEX_FINDINGS));

        // Register actions
        addApiAction(new ApiAction(ACTION_CLEAR));
        addApiAction(new ApiAction(ACTION_EXPORT, new String[] {"format", "scope"}));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case VIEW_MESSAGES:
                return handleViewMessages(params);
            case VIEW_MESSAGE:
                return handleViewMessage(params);
            case VIEW_MESSAGE_COUNT:
                return handleViewMessageCount();
            case VIEW_REGEX_FINDINGS:
                return handleViewRegexFindings();
            default:
                throw new ApiException(ApiException.Type.BAD_VIEW);
        }
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_CLEAR:
                return handleActionClear();
            case ACTION_EXPORT:
                return handleActionExport(params);
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
    }

    private ApiResponse handleViewMessages(JSONObject params) {
        int offset = getParam(params, "offset", 0);
        int count = getParam(params, "count", 100);

        ApiResponseList response = new ApiResponseList("messages");
        List<BlazorPackMessage> messages = extension.getPanelMessages(offset, count);

        for (BlazorPackMessage msg : messages) {
            response.addItem(messageToResponse(msg));
        }

        return response;
    }

    private ApiResponse handleViewMessage(JSONObject params) throws ApiException {
        int id = params.getInt("id");
        BlazorPackMessage msg = extension.getPanelMessageById(id);
        if (msg == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "Message not found: " + id);
        }
        return messageToResponse(msg);
    }

    private ApiResponse handleViewMessageCount() {
        int count = extension.getPanelMessageCount();
        return new ApiResponseElement("messageCount", String.valueOf(count));
    }

    private ApiResponse handleViewRegexFindings() {
        ApiResponseList response = new ApiResponseList("regexFindings");
        for (com.crimsonwall.crimsonblazordecoder.regex.RegexEntry entry :
                extension.getRegexConfig().getEntries()) {
            Map<String, String> vals = new LinkedHashMap<>();
            vals.put("name", entry.getName());
            vals.put("pattern", entry.getPattern());
            vals.put("activeC2S", String.valueOf(entry.isActiveC2S()));
            vals.put("activeS2C", String.valueOf(entry.isActiveS2C()));
            vals.put("raiseAlert", String.valueOf(entry.isRaiseAlert()));
            vals.put("alertRisk", String.valueOf(entry.getAlertRisk()));
            response.addItem(new ApiResponseSet<>("finding", vals));
        }
        return response;
    }

    private ApiResponse handleActionClear() {
        extension.clearDecodedMessages();
        return new ApiResponseElement("result", "OK");
    }

    private ApiResponse handleActionExport(JSONObject params) throws ApiException {
        String format = getParam(params, "format", "json");
        String scope = getParam(params, "scope", "all");

        try {
            String filePath = extension.exportMessages(format, scope);
            if (filePath != null) {
                return new ApiResponseElement("filePath", filePath);
            } else {
                throw new ApiException(ApiException.Type.INTERNAL_ERROR, "Export produced no output");
            }
        } catch (Exception e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }

    private static ApiResponseSet<String> messageToResponse(BlazorPackMessage msg) {
        Map<String, String> vals = new LinkedHashMap<>();
        vals.put("dbId", String.valueOf(msg.getDbId()));
        vals.put("channelId", String.valueOf(msg.getMessageId()));
        vals.put("timestamp", String.valueOf(msg.getTimestamp()));
        vals.put("type", msg.getMessageType() != null ? msg.getMessageType().name() : "UNKNOWN");
        vals.put("outgoing", String.valueOf(msg.isOutgoing()));
        vals.put("binary", String.valueOf(msg.isBinary()));
        vals.put("marked", String.valueOf(msg.isMarked()));
        vals.put("invocationId", msg.getInvocationId() != null ? msg.getInvocationId() : "");
        vals.put("method", msg.getMethod() != null ? msg.getMethod() : "");
        vals.put("decodedJson", msg.toPrettyJson());
        if (msg.getNotes() != null) {
            vals.put("notes", msg.getNotes());
        }
        return new ApiResponseSet<>("message", vals);
    }
}
