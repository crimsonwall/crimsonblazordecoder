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
package com.crimsonwall.crimsonblazordecoder.scan;

import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.LinkedHashSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;
import com.crimsonwall.crimsonblazordecoder.ExtensionCrimsonBlazorDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.regex.RegexConfig;
import com.crimsonwall.crimsonblazordecoder.regex.RegexEntry;

/**
 * WebSocket passive scan rule that applies the Blazor Decoder regex engine to decoded messages.
 *
 * <p>This rule is intended to be called directly by the extension when Blazor messages are decoded,
 * rather than through the standard HTTP passive scan pipeline. It provides integration with ZAP's
 * passive scan infrastructure for future WebSocket passive scan support.
 */
public class BlazorRegexPassiveScanRule extends PluginPassiveScanner {

    private static final Logger LOGGER = LogManager.getLogger(BlazorRegexPassiveScanRule.class);

    private static final int PLUGIN_ID = 60200;
    private static final String NAME = "Crimson Blazor Decoder - Regex Scan";

    /** Maximum regex input length per message. */
    private static final int MAX_REGEX_INPUT = 5000;

    private ExtensionCrimsonBlazorDecoder extension;

    /**
     * Creates the passive scan rule.
     *
     * @param extension the parent extension for accessing regex configuration
     */
    public BlazorRegexPassiveScanRule(ExtensionCrimsonBlazorDecoder extension) {
        this.extension = extension;
    }

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {
        // No-op for HTTP requests
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, net.htmlparser.jericho.Source source) {
        // No-op for HTTP responses — this scanner operates on decoded Blazor messages
    }

    /**
     * Scans a decoded Blazor message against all active regex rules and raises alerts for matches.
     *
     * <p>Delegates to {@link com.crimsonwall.crimsonblazordecoder.alert.BlazorAlertHelper} to raise
     * proper ZAP Alerts with de-duplication. This method collects matching rule names and then
     * forwards them to the alert helper.
     *
     * @param message the decoded Blazor Pack message
     * @param channelId the WebSocket channel ID
     */
    public void scanBlazorMessage(BlazorPackMessage message, int channelId) {
        if (extension == null) {
            return;
        }

        RegexConfig config = extension.getRegexConfig();
        if (config == null) {
            return;
        }

        String json = message.toDecodedJson();
        if (json == null || json.isEmpty()) {
            return;
        }

        if (json.length() > MAX_REGEX_INPUT) {
            json = json.substring(0, MAX_REGEX_INPUT);
        }

        boolean outgoing = message.isOutgoing();
        List<RegexEntry> entries =
                outgoing ? config.getActiveC2SEntries() : config.getActiveS2CEntries();

        Set<String> matchedRules = new LinkedHashSet<>();

        for (RegexEntry entry : entries) {
            if (!entry.isRaiseAlert()) {
                continue;
            }

            Pattern p = entry.getCompiledPattern();
            if (p == null) {
                continue;
            }

            try {
                Matcher m = p.matcher(json);
                if (m.find()) {
                    matchedRules.add(entry.getName());
                    LOGGER.debug(
                            "Passive scan match: rule={}, channel={}", entry.getName(), channelId);
                }
            } catch (Exception e) {
                // Skip individual pattern errors
            }
        }

        // Delegate alert creation to BlazorAlertHelper for proper ZAP integration
        if (!matchedRules.isEmpty()) {
            com.crimsonwall.crimsonblazordecoder.alert.BlazorAlertHelper helper = extension.getAlertHelper();
            if (helper != null) {
                helper.raiseAlertsIfNeeded(message, matchedRules, config);
            }
        }
    }

    @Override
    public boolean appliesToHistoryType(int historyType) {
        return false; // Not applicable to standard HTTP history types
    }
}
