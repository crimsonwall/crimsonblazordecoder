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
package com.crimsonwall.crimsonblazordecoder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackEncoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.regex.RegexConfig;
import com.crimsonwall.crimsonblazordecoder.regex.RegexEntry;
import com.crimsonwall.crimsonblazordecoder.regex.RegexMatcher;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;

/** Tests the limits for one frame and the data that the rules can read. */
class FrameLimitTest {

    private static final String ADDRESS = "cw-user@crimsonwall.com";
    private static final String EMAIL = "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}";
    private static final String NOTE = "crimsonNotChecked";

    private final BlazorPackDecoder decoder = new BlazorPackDecoder();
    private final BlazorPackEncoder encoder = new BlazorPackEncoder();

    private byte[] frame(String json) {
        return encoder.encodeAsBlazerPack(encoder.parseJson(json));
    }

    private BlazorPackMessage binary(String... hubMessages) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String one : hubMessages) {
            out.writeBytes(frame(one));
        }
        return decoder.decode(out.toByteArray(), false);
    }

    private BlazorPackMessage text(String records) {
        return decoder.decode(records.getBytes(StandardCharsets.UTF_8), true);
    }

    private static String call(String argument) {
        return "[1, {}, null, \"CW.T\", [\"" + argument + "\"]]";
    }

    private static RegexConfig rules(String... patterns) {
        Constant.setZapHome(System.getProperty("crimson.test.zapHome"));
        RegexConfig config = new RegexConfig();
        List<RegexEntry> entries = new java.util.ArrayList<>();
        for (int i = 0; i < patterns.length; i++) {
            entries.add(new RegexEntry("crimson-rule-" + i, patterns[i], true, true));
        }
        config.setEntries(entries);
        return config;
    }

    private static Set<String> email(BlazorPackMessage message) {
        return RegexMatcher.findMatches(message, rules(EMAIL));
    }

    @Test
    void stringsWithNestedBracketsGiveABoundedText() {
        String deep = "\"" + "[".repeat(1_000) + "]".repeat(1_000) + "\"";
        String record =
                "{\"type\":1,\"target\":\"CW.T\",\"arguments\":[\""
                        + ADDRESS
                        + "\""
                        + ("," + deep).repeat(200)
                        + "]}";
        BlazorPackMessage message = text(record);
        assertEquals("CW.T", message.getMethod());
        assertTrue(message.toPrettyJson().length() < 2_500_000);
        assertTrue(message.toDecodedJson().length() < 2_500_000);
        assertEquals(Set.of("crimson-rule-0"), email(message));
    }

    @Test
    void jsonInAStringStillBecomesStructure() {
        BlazorPackMessage message =
                text(
                        "{\"type\":1,\"target\":\"CW.T\",\"arguments\":"
                                + "[\"{\\\"password\\\":\\\"CW-pass\\\"}\"]}");
        assertTrue(message.toDecodedJson().contains("\"password\": \"CW-pass\""));
    }

    @Test
    void manyDeepValuesGiveOneMarker() {
        String nils = "[" + "null,".repeat(100_000) + "null]";
        BlazorPackMessage message =
                binary("[1, {}, null, \"CW.T\", " + "[".repeat(16) + nils + "]".repeat(16) + "]");
        assertTrue(message.getRawPayload().length() < 1_000, message.getRawPayload());
        assertTrue(message.getDecodedData().containsKey(NOTE));
    }

    @Test
    void aFrameWithTooManyValuesIsMarkedAndTheNextMessageIsRead() {
        String nils = "[" + "0,".repeat(150_000) + "0]";
        String large = "[1, {}, null, \"CW.Big\", [" + nils + "," + nils + "," + nils + "]]";
        BlazorPackMessage message = binary(large, call(ADDRESS));
        assertTrue(message.getDecodedData().containsKey(NOTE));
        assertTrue(message.toPrettyJson().length() < 2_500_000);
        assertEquals(Set.of("crimson-rule-0"), email(message));

        BlazorPackMessage textFrame =
                text(
                        "{\"type\":1,\"target\":\"CW.Big\",\"arguments\":["
                                + nils
                                + ","
                                + nils
                                + ","
                                + nils
                                + "]}\u001e{\"data\":\""
                                + ADDRESS
                                + "\"}");
        assertTrue(textFrame.getDecodedData().containsKey(NOTE));
        assertEquals(Set.of("crimson-rule-0"), email(textFrame));
    }

    @Test
    void longMessagesShareOneLimitAndAShortOneStaysComplete() {
        String[] frames = new String[500];
        for (int i = 0; i < frames.length; i++) {
            frames[i] = call("a".repeat(5_000));
        }
        frames[250] = call(ADDRESS);
        BlazorPackMessage message = binary(frames);
        long total = RegexMatcher.matchInputs(message).stream().mapToLong(String::length).sum();
        assertTrue(total <= BlazorPackMessage.MAX_RULE_FRAME, "read " + total);
        assertTrue(message.getDecodedData().containsKey(NOTE));
        Set<String> matches =
                assertTimeoutPreemptively(Duration.ofSeconds(40), () -> email(message));
        assertTrue(matches.contains("crimson-rule-0"), matches.toString());
    }

    @Test
    void aSmallFrameHasNoMarker() {
        BlazorPackMessage message = binary(call(ADDRESS), call("CW-value"), "[6]");
        assertFalse(message.getDecodedData().containsKey(NOTE));
        assertEquals(Set.of("crimson-rule-0"), email(message));
    }

    @Test
    void longDataIsMarked() {
        BlazorPackMessage message = binary(call("c".repeat(6_000) + ADDRESS));
        assertTrue(message.getDecodedData().containsKey(NOTE));
    }

    @Test
    void aSlowRuleSaysThatItDidNotCheck() {
        String slow = "a*a*a*a*c";
        BlazorPackMessage message =
                binary(call("a".repeat(400)), call("a".repeat(401)));
        Set<String> matches = RegexMatcher.findMatches(message, rules(slow));
        assertEquals(Set.of(RegexMatcher.NOT_CHECKED_PREFIX + "crimson-rule-0"), matches);
    }

    @Test
    void threeSlowMessagesDoNotStopARule() {
        String slow = "x*x*x*x*y|CW-secret";
        String run = call("x".repeat(400));
        // The value is not in the last message, because the rules read the last message first.
        BlazorPackMessage message =
                binary(run, run, run, call("CW-secret " + "z".repeat(600)), run);
        assertTrue(RegexMatcher.findMatches(message, rules(slow)).contains("crimson-rule-0"));
    }

    @Test
    void aRecordThatLooksLikeAPingKeepsItsData() {
        String next = "\u001e{\"type\":1,\"target\":\"CW.T\"}";
        for (String record :
                List.of(
                        "{\"type\":6,\"data\":\"" + ADDRESS + "\"}",
                        "{\"ping\":true,\"data\":\"" + ADDRESS + "\"}",
                        "{\"Ping\":\"" + ADDRESS + "\"}")) {
            BlazorPackMessage message = text(record + next);
            assertEquals("CW.T", message.getMethod());
            assertEquals(Set.of("crimson-rule-0"), email(message), record);
        }
        assertEquals("CW.T", text("{\"type\":1,\"target\":\"CW.T\"}\u001e{\"type\":6}").getMethod());
    }

    @Test
    void extraFieldsAndElementsReachTheRules() {
        for (String record :
                List.of(
                        "{\"type\":1,\"target\":\"CW.T\",\"crimson\":\"" + ADDRESS + "\"}",
                        "{\"type\":3,\"crimson\":\"" + ADDRESS + "\"}",
                        "{\"type\":1,\"target\":\"CW.T\",\"data\":\""
                                + ADDRESS
                                + "\",\"data\":\"CW-value\"}",
                        "{\"type\":1,\"target\":\"CW.T\"} \"" + ADDRESS + "\"",
                        "{\"type\":3,\"result\":[0,0,0,0,\"x\"],\"arg_4_0\":\"" + ADDRESS + "\"}")) {
            assertEquals(Set.of("crimson-rule-0"), email(text(record)), record);
        }
        for (String hub :
                List.of(
                        "[6, \"" + ADDRESS + "\"]",
                        "[7, \"" + ADDRESS + "\"]",
                        "[3, {}, \"1\", 3, [\"" + ADDRESS + "\", \"CW\"]]")) {
            assertEquals(Set.of("crimson-rule-0"), email(binary(hub, call("CW"))), hub);
        }
        // A value that is not a hub message.
        assertEquals(
                Set.of("crimson-rule-0"), email(binary(call("CW"), "\"" + ADDRESS + "\"")));
    }

    @Test
    void theRawBytesOfARenderBatchStaySkipped() {
        BlazorPackMessage message =
                binary(
                        "[1, {}, null, \"JS.RenderBatch\", [2, {\"$bin\":\""
                                + "00".repeat(40)
                                + "\"}]]");
        assertFalse(RegexMatcher.matchInputs(message).toString().contains("\"arg_4_1\""));
    }

    @Test
    void aTextFrameAfterAByteTwoIsReadAsText() {
        // The VarInt for 785 is the same as the first bytes of a binary Ping.
        String json = "{\"type\":1,\"target\":\"CW.T\",\"arguments\":[\"" + ADDRESS + "\"]}";
        json = json + " ".repeat(785 - json.length());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {2, (byte) 0x91, 6});
        out.writeBytes(json.getBytes(StandardCharsets.UTF_8));
        BlazorPackMessage message = decoder.decode(out.toByteArray(), false);
        assertNotNull(message);
        assertEquals("CW.T", message.getMethod());
    }

    @Test
    void aRuleCopyKeepsTheRuleTexts() {
        BlazorPackMessage message = binary(call(ADDRESS));
        BlazorPackMessage copy = message.ruleCopy();
        assertNull(copy.getRawPayload());
        assertEquals(RegexMatcher.matchInputs(message), RegexMatcher.matchInputs(copy));
    }
}
