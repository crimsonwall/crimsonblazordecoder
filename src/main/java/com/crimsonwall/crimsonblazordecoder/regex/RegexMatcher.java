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
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/** Matches decoded messages against the active regex rules. This class has no UI code. */
public final class RegexMatcher {

    /** The maximum number of characters that a rule reads from one message of a frame. */
    public static final int MAX_REGEX_INPUT = BlazorPackMessage.MAX_RULE_PART;

    /** The start of the result name for a rule that did not check all of a frame. */
    public static final String NOT_CHECKED_PREFIX = "Not checked completely: ";

    /** The character reads that one rule can use for one frame. */
    static final long RULE_READ_BUDGET = 300_000_000L;

    /** The time that all rules can use for one frame. */
    private static final long FRAME_NANOS = TimeUnit.SECONDS.toNanos(10);

    private static final Logger LOGGER = LogManager.getLogger(RegexMatcher.class);

    // Rules that already have a log line.
    private static final Set<String> REPORTED = ConcurrentHashMap.newKeySet();

    private RegexMatcher() {}

    /** The result of one rule. The match is null when there is none. */
    private record Result(String match, boolean complete) {}

    /**
     * Returns the texts of a message that the rules can read. A batched frame has one text for
     * each message. The shortest text comes first, so that long texts cannot use the budget first.
     *
     * @param message the decoded message
     * @return the texts, within the limits of the message and the frame
     */
    public static List<String> matchInputs(BlazorPackMessage message) {
        return message.ruleInput().texts().stream()
                .sorted(java.util.Comparator.comparingInt(String::length))
                .toList();
    }

    /**
     * Finds the rules that match a message.
     *
     * @param message the decoded message
     * @param config the regex rules
     * @return the names of the matching rules. A rule that could not check all of the message
     *     has the {@link #NOT_CHECKED_PREFIX}.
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
        long deadline = System.nanoTime() + FRAME_NANOS;

        for (RegexEntry entry : entries) {
            Pattern p = entry.getCompiledPattern();
            if (p == null) {
                continue;
            }
            Result result = search(p, entry.getName(), inputs, deadline);
            if (result.match() != null) {
                matched.add(entry.getName());
            } else if (!result.complete()) {
                matched.add(NOT_CHECKED_PREFIX + entry.getName());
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
        return search(pattern, ruleName, inputs, System.nanoTime() + FRAME_NANOS).match();
    }

    /** Runs one rule within its read budget and the time limit of the frame. */
    private static Result search(
            Pattern pattern, String ruleName, List<String> inputs, long deadline) {
        long budget = RULE_READ_BUDGET;
        boolean complete = true;
        for (String input : inputs) {
            if (budget <= 0 || System.nanoTime() - deadline > 0) {
                return new Result(null, false);
            }
            int limit = (int) Math.min(budget, BoundedCharSequence.limitFor(input.length()));
            BoundedCharSequence bounded = new BoundedCharSequence(input, limit);
            try {
                java.util.regex.Matcher matcher = pattern.matcher(bounded);
                if (matcher.find()) {
                    return new Result(matcher.group(), complete);
                }
            } catch (RuntimeException | StackOverflowError e) {
                // The pattern is too expensive for this input. Skip it and tell the user once.
                complete = false;
                if (REPORTED.add(ruleName)) {
                    LOGGER.warn(
                            "Regex rule '{}' is too slow for a message. It was skipped.", ruleName);
                }
            }
            budget -= bounded.reads();
        }
        return new Result(null, complete);
    }
}
