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
package com.crimsonwall.crimsonblazordecoder.alert;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.IntFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.regex.BoundedCharSequence;
import com.crimsonwall.crimsonblazordecoder.regex.RegexMatcher;
import com.crimsonwall.crimsonblazordecoder.regex.RegexConfig;
import com.crimsonwall.crimsonblazordecoder.regex.RegexEntry;

/**
 * Helper class that raises ZAP Alerts when regex rules match decoded Blazor messages.
 *
 * <p>Alerts are de-duplicated by (rule name + channel + normalised evidence) to prevent spam on
 * repeated frames carrying the same sensitive data.
 *
 * <p>Plugin IDs use the range 60100-60199 to avoid collisions with other ZAP add-ons.
 */
public class BlazorAlertHelper {

    private static final Logger LOGGER = LogManager.getLogger(BlazorAlertHelper.class);

    /** Base plugin ID for Blazor Decoder alerts. */
    private static final int BASE_PLUGIN_ID = 60100;

    /** Maximum evidence length for alert deduplication. */
    private static final int MAX_EVIDENCE_LENGTH = 256;

    /** De-duplication set: "ruleName|channelId|evidencePrefix". */
    private final Set<String> raisedAlerts = ConcurrentHashMap.newKeySet();

    /** Maximum evidence string to pass to ZAP Alert. */
    private static final int MAX_ALERT_EVIDENCE = 200;

    /** Returns the WebSocket handshake of a channel, or null. */
    private final IntFunction<HistoryReference> handshakeLookup;

    /**
     * Creates the helper.
     *
     * @param handshakeLookup returns the handshake of a channel ID, or null
     */
    public BlazorAlertHelper(IntFunction<HistoryReference> handshakeLookup) {
        this.handshakeLookup = handshakeLookup;
    }

    /**
     * Checks matched regex rules against the alert configuration and raises ZAP Alerts for rules
     * that have {@code raiseAlert} enabled.
     *
     * @param message the decoded message that matched
     * @param matchedRules the set of rule names that matched
     * @param regexConfig the regex configuration
     */
    public void raiseAlertsIfNeeded(
            BlazorPackMessage message, Set<String> matchedRules, RegexConfig regexConfig) {

        if (matchedRules == null || matchedRules.isEmpty()) {
            return;
        }

        ExtensionAlert extAlert =
                Control.getSingleton()
                        .getExtensionLoader()
                        .getExtension(ExtensionAlert.class);
        if (extAlert == null) {
            return;
        }

        for (RegexEntry entry : regexConfig.getEntries()) {
            if (!entry.isRaiseAlert()) {
                continue;
            }
            if (!matchedRules.contains(entry.getName())) {
                continue;
            }

            // Only raise for the correct direction
            boolean outgoing = message.isOutgoing();
            if (outgoing && !entry.isActiveC2S()) {
                continue;
            }
            if (!outgoing && !entry.isActiveS2C()) {
                continue;
            }

            String evidence = extractEvidence(message, entry);
            if (evidence == null) {
                evidence = "Matched in decoded message";
            }

            // Reserve the key first. This stops two threads from raising the same alert.
            String dedupKey =
                    entry.getName()
                            + "|"
                            + message.getMessageId()
                            + "|"
                            + normaliseEvidence(evidence);
            if (!raisedAlerts.add(dedupKey)) {
                continue; // Already raised
            }

            boolean givenToZap = false;
            try {
                givenToZap = raiseAlert(extAlert, message, entry, evidence);
            } catch (Exception e) {
                LOGGER.error("Failed to raise alert for rule {}", entry.getName(), e);
            } finally {
                // Release the key when ZAP did not get the alert. A later message can try again.
                if (!givenToZap) {
                    raisedAlerts.remove(dedupKey);
                }
            }
        }
    }

    /**
     * Gives one alert to ZAP. ZAP rejects an alert that has no HTTP message or no URI.
     *
     * @return true when ZAP got the alert
     */
    private boolean raiseAlert(
            ExtensionAlert extAlert,
            BlazorPackMessage message,
            RegexEntry entry,
            String evidence)
            throws HttpMalformedHeaderException, DatabaseException {
        HistoryReference handshake = handshakeLookup.apply(message.getMessageId());
        if (handshake == null) {
            LOGGER.debug(
                    "No handshake for channel {}. Skipped alert for rule {}",
                    message.getMessageId(),
                    entry.getName());
            return false;
        }
        HttpMessage handshakeMessage = handshake.getHttpMessage();

        Alert alert = new Alert(BASE_PLUGIN_ID + Math.abs(entry.getName().hashCode() % 100));
        alert.setName(entry.getName());
        alert.setRisk(entry.getAlertRisk());
        alert.setConfidence(entry.getAlertConfidence());
        alert.setDescription(
                "Regex rule \""
                        + entry.getName()
                        + "\" matched sensitive data in a decoded Blazor Pack message.");
        alert.setEvidence(
                evidence.length() > MAX_ALERT_EVIDENCE
                        ? evidence.substring(0, MAX_ALERT_EVIDENCE)
                        : evidence);
        alert.setMessage(handshakeMessage);
        alert.setUri(handshakeMessage.getRequestHeader().getURI().toString());

        extAlert.alertFound(alert, handshake);
        LOGGER.info(
                "Raised ZAP Alert: rule={}, channel={}, risk={}",
                entry.getName(),
                message.getMessageId(),
                entry.getAlertRisk());
        return true;
    }

    /** Extract the first matching substring as evidence for the alert. */
    private String extractEvidence(BlazorPackMessage message, RegexEntry entry) {
        Pattern p = entry.getCompiledPattern();
        if (p == null) {
            return null;
        }

        String json = RegexMatcher.matchInput(message);
        if (json.isEmpty()) {
            return null;
        }

        try {
            Matcher m =
                    p.matcher(
                            new BoundedCharSequence(
                                    json, BoundedCharSequence.limitFor(json.length())));
            if (m.find()) {
                String match = m.group();
                return match.length() > MAX_EVIDENCE_LENGTH
                        ? match.substring(0, MAX_EVIDENCE_LENGTH)
                        : match;
            }
        } catch (Exception | StackOverflowError e) {
            // Pattern matching failed
        }
        return null;
    }

    /** Normalise evidence for de-duplication by trimming and collapsing whitespace. */
    private static String normaliseEvidence(String evidence) {
        if (evidence == null) {
            return "";
        }
        return evidence.trim().replaceAll("\\s+", " ");
    }

    /** Clears the alert de-duplication set. Call when the session changes. */
    public void clearDedup() {
        raisedAlerts.clear();
    }
}
