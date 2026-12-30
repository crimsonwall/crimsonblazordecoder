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

import java.util.regex.Pattern;

/**
 * A user-defined regex rule that can be matched against decoded Blazor messages.
 *
 * <p>Each entry has a name, a regex pattern string, and separate enable flags for
 * client-to-server (C2S) and server-to-client (S2C) traffic directions.
 */
public class RegexEntry {

    private String name;
    private String pattern;
    private boolean activeC2S;
    private boolean activeS2C;
    private boolean raiseAlert;
    private int alertRisk = AlertRisk.MEDIUM;
    private int alertConfidence = AlertConfidence.MEDIUM;

    /** Cached compiled pattern, lazily initialised. Volatile for thread-safe publish. */
    private volatile transient Pattern compiledPattern;

    /**
     * Creates an empty, inactive entry.
     */
    public RegexEntry() {
        this("", "", false, false);
    }

    /**
     * Creates a regex entry with the given properties.
     *
     * @param name     display name of the rule
     * @param pattern  Java regex pattern string
     * @param activeC2S whether this rule is active for client-to-server traffic
     * @param activeS2C whether this rule is active for server-to-client traffic
     */
    public RegexEntry(String name, String pattern, boolean activeC2S, boolean activeS2C) {
        this(name, pattern, activeC2S, activeS2C, false, AlertRisk.MEDIUM, AlertConfidence.MEDIUM);
    }

    /**
     * Creates a regex entry with all properties including alert configuration.
     *
     * @param name     display name of the rule
     * @param pattern  Java regex pattern string
     * @param activeC2S whether this rule is active for client-to-server traffic
     * @param activeS2C whether this rule is active for server-to-client traffic
     * @param raiseAlert whether to raise a ZAP Alert when this rule matches
     * @param alertRisk the alert risk level (0=Info, 1=Low, 2=Medium, 3=High)
     * @param alertConfidence the alert confidence level (0=False Positive, 1=Low, 2=Medium, 3=High, 4=Confirmed)
     */
    public RegexEntry(String name, String pattern, boolean activeC2S, boolean activeS2C,
            boolean raiseAlert, int alertRisk, int alertConfidence) {
        this.name = name;
        this.pattern = pattern;
        this.activeC2S = activeC2S;
        this.activeS2C = activeS2C;
        this.raiseAlert = raiseAlert;
        this.alertRisk = alertRisk;
        this.alertConfidence = alertConfidence;
    }

    /**
     * Returns the display name of this rule.
     *
     * @return the rule name
     */
    public String getName() {
        return name;
    }

    /**
     * Sets the display name of this rule.
     *
     * @param name the new name
     */
    public void setName(String name) {
        this.name = name;
    }

    /**
     * Returns the regex pattern string.
     *
     * @return the pattern string, never null
     */
    public String getPattern() {
        return pattern;
    }

    /**
     * Sets the regex pattern string and invalidates the cached compiled pattern.
     *
     * @param pattern the new pattern string
     */
    public void setPattern(String pattern) {
        this.pattern = pattern;
        this.compiledPattern = null;
    }

    /**
     * Returns whether this rule is active for client-to-server traffic.
     *
     * @return {@code true} if active for C2S direction
     */
    public boolean isActiveC2S() {
        return activeC2S;
    }

    /**
     * Sets whether this rule is active for client-to-server traffic.
     *
     * @param activeC2S {@code true} to enable for C2S direction
     */
    public void setActiveC2S(boolean activeC2S) {
        this.activeC2S = activeC2S;
    }

    /**
     * Returns whether this rule is active for server-to-client traffic.
     *
     * @return {@code true} if active for S2C direction
     */
    public boolean isActiveS2C() {
        return activeS2C;
    }

    /**
     * Sets whether this rule is active for server-to-client traffic.
     *
     * @param activeS2C {@code true} to enable for S2C direction
     */
    public void setActiveS2C(boolean activeS2C) {
        this.activeS2C = activeS2C;
    }

    /** Alert risk level constants matching ZAP's Alert risk levels. */
    public static final class AlertRisk {
        public static final int INFO = 0;
        public static final int LOW = 1;
        public static final int MEDIUM = 2;
        public static final int HIGH = 3;
    }

    /** Alert confidence level constants matching ZAP's Alert confidence levels. */
    public static final class AlertConfidence {
        public static final int FALSE_POSITIVE = 0;
        public static final int LOW = 1;
        public static final int MEDIUM = 2;
        public static final int HIGH = 3;
        public static final int CONFIRMED = 4;
    }

    /**
     * Returns whether this rule should raise a ZAP Alert on match.
     *
     * @return {@code true} if alerts should be raised
     */
    public boolean isRaiseAlert() {
        return raiseAlert;
    }

    /**
     * Sets whether this rule should raise a ZAP Alert on match.
     *
     * @param raiseAlert {@code true} to enable alerts
     */
    public void setRaiseAlert(boolean raiseAlert) {
        this.raiseAlert = raiseAlert;
    }

    /**
     * Returns the alert risk level.
     *
     * @return the risk level (0=Info, 1=Low, 2=Medium, 3=High)
     */
    public int getAlertRisk() {
        return alertRisk;
    }

    /**
     * Sets the alert risk level.
     *
     * @param alertRisk the risk level
     */
    public void setAlertRisk(int alertRisk) {
        this.alertRisk = alertRisk;
    }

    /**
     * Returns the alert confidence level.
     *
     * @return the confidence level (0-4)
     */
    public int getAlertConfidence() {
        return alertConfidence;
    }

    /**
     * Sets the alert confidence level.
     *
     * @param alertConfidence the confidence level
     */
    public void setAlertConfidence(int alertConfidence) {
        this.alertConfidence = alertConfidence;
    }

    /**
     * Returns a compiled {@link Pattern}, or {@code null} if the pattern string is empty or invalid.
     *
     * <p>The compiled pattern is cached for reuse. Thread-safe via volatile publish.
     *
     * @return the compiled pattern, or null if unavailable
     */
    public Pattern getCompiledPattern() {
        if (compiledPattern != null) {
            return compiledPattern;
        }
        if (pattern == null || pattern.isEmpty()) {
            return null;
        }
        try {
            compiledPattern = Pattern.compile(pattern);
            return compiledPattern;
        } catch (Exception e) {
            return null;
        }
    }
}
