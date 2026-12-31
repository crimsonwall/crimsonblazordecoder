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
package com.crimsonwall.crimsonblazordecoder.regex;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** Matches decoded messages against the active regex rules. This class has no UI code. */
public final class RegexMatcher {

    /** The maximum number of characters that a rule reads from one message of a frame. */
    public static final int MAX_REGEX_INPUT = 5000;

    private static final Logger LOGGER = LogManager.getLogger(RegexMatcher.class);

    // Rules that already have a log line.
    private static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();

    private RegexMatcher() {}

    /** A rule stops after this number of failed parts. This limits the time for one frame. */
    private static final int MAX_FAILED_PARTS = 3;

    /**
     * Returns the texts of a message that the rules can read. A batched frame has one text for
     * each message.
     *
     * @param message the decoded message
     * @return the decoded data, each text cut to {@link #MAX_REGEX_INPUT} characters
     */
    public static List<String> matchInputs(BlazorPackMessage message) {
        return message.toDecodedJsonParts().stream()
                .map(
                        part ->
                                part.length() > MAX_REGEX_INPUT
                                        ? part.substring(0, MAX_REGEX_INPUT)
                                        : part)
                .toList();
    }

    /**
     * Finds the rules that match a message.
     *
     * @param message the decoded message
     * @param config the regex rules
     * @return the names of the matching rules, or an empty set
     */
    public static Set<String> findMatches(BlazorPackMessage message, RegexConfig config) {
        Set<String> matched = new LinkedHashSet<>();

        // The message direction selects the rule list.
        List<RegexEntry> entries =
                message.isOutgoing()
                        ? config.getActiveC2SEntries()
                        : config.getActiveS2CEntries();
        if (entries.isEmpty()) {
            return matched;
        }
        List<String> inputs = matchInputs(message);

        for (RegexEntry entry : entries) {
            Pattern p = entry.getCompiledPattern();
            if (p != null && find(p, entry.getName(), inputs) != null) {
                matched.add(entry.getName());
            }
        }
        return matched;
    }

    /**
     * Finds the first match of a pattern in the texts.
     *
     * @param pattern the compiled rule
     * @param ruleName the rule name for the log
     * @param inputs the texts from {@link #matchInputs}
     * @return the matched text, or null
     */
    public static String find(Pattern pattern, String ruleName, List<String> inputs) {
        int failed = 0;
        for (String input : inputs) {
            try {
                java.util.regex.Matcher matcher =
                        pattern.matcher(
                                new BoundedCharSequence(
                                        input, BoundedCharSequence.limitFor(input.length())));
                if (matcher.find()) {
                    return matcher.group();
                }
            } catch (RuntimeException | StackOverflowError e) {
                // The pattern is too expensive for this input. Skip it and tell the user once.
                if (REPORTED.add(ruleName)) {
                    LOGGER.warn(
                            "Regex rule '{}' is too slow for a message. It was skipped.", ruleName);
                }
                if (++failed >= MAX_FAILED_PARTS) {
                    return null;
                }
            }
        }
        return null;
    }
}
