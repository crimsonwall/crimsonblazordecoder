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

    /** The maximum number of characters that a rule reads from one message. */
    public static final int MAX_REGEX_INPUT = 5000;

    private static final Logger LOGGER = LogManager.getLogger(RegexMatcher.class);

    // Rules that already have a log line.
    private static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();

    private RegexMatcher() {}

    /**
     * Returns the text of a message that the rules can read.
     *
     * @param message the decoded message
     * @return the decoded data, cut to {@link #MAX_REGEX_INPUT} characters
     */
    public static String matchInput(BlazorPackMessage message) {
        String json = message.toDecodedJson();
        if (json == null) {
            return "";
        }
        return json.length() > MAX_REGEX_INPUT ? json.substring(0, MAX_REGEX_INPUT) : json;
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
        String input = matchInput(message);
        if (input.isEmpty()) {
            return matched;
        }

        // The message direction selects the rule list.
        List<RegexEntry> entries =
                message.isOutgoing()
                        ? config.getActiveC2SEntries()
                        : config.getActiveS2CEntries();

        for (RegexEntry entry : entries) {
            Pattern p = entry.getCompiledPattern();
            if (p == null) {
                continue;
            }
            try {
                CharSequence bounded =
                        new BoundedCharSequence(
                                input, BoundedCharSequence.limitFor(input.length()));
                if (p.matcher(bounded).find()) {
                    matched.add(entry.getName());
                }
            } catch (RuntimeException | StackOverflowError e) {
                // The pattern is too expensive for this input. Skip it and tell the user once.
                if (REPORTED.add(entry.getName())) {
                    LOGGER.warn(
                            "Regex rule '{}' is too slow for a message. It was skipped.",
                            entry.getName());
                }
            }
        }
        return matched;
    }
}
