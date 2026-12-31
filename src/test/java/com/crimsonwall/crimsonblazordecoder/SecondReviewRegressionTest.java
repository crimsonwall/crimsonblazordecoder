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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackEncoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.regex.RegexConfig;
import com.crimsonwall.crimsonblazordecoder.regex.RegexEntry;
import com.crimsonwall.crimsonblazordecoder.regex.RegexMatcher;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;

/** Regression tests for the findings of the second review. */
class SecondReviewRegressionTest {

    private static final String ADDRESS = "cw-user@crimsonwall.com";
    private static final String EMAIL = "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}";

    private final BlazorPackDecoder decoder = new BlazorPackDecoder();
    private final BlazorPackEncoder encoder = new BlazorPackEncoder();

    private byte[] frame(String json) {
        return encoder.encodeAsBlazerPack(encoder.parseJson(json));
    }

    private static String call(String target, String argument) {
        return "[1, {}, null, \"" + target + "\", [\"" + argument + "\"]]";
    }

    private BlazorPackMessage text(String records) {
        return decoder.decode(records.getBytes(StandardCharsets.UTF_8), true);
    }

    private static RegexConfig emailRule() {
        Constant.setZapHome(System.getProperty("crimson.test.zapHome"));
        RegexConfig config = new RegexConfig();
        config.setEntries(List.of(new RegexEntry("crimson-email", EMAIL, true, true)));
        return config;
    }

    @Test
    void pingsDoNotHideALaterMessage() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < 500; i++) {
            out.writeBytes(frame("[6]"));
        }
        out.writeBytes(frame(call("CW.Last", ADDRESS)));
        BlazorPackMessage message = decoder.decode(out.toByteArray(), false);
        assertEquals("CW.Last", message.getMethod());
        assertTrue(message.toDecodedJson().contains(ADDRESS));
    }

    @Test
    void theLastMessageOfAFullBatchIsCheckedAndTheRestIsMarked() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (int i = 0; i < 600; i++) {
            out.writeBytes(frame(call("CW.A", "CW-value")));
        }
        out.writeBytes(frame(call("CW.Last", ADDRESS)));
        BlazorPackMessage binary = decoder.decode(out.toByteArray(), false);
        String record = "{\"type\":1,\"target\":\"CW.A\",\"arguments\":[]}\u001e";
        BlazorPackMessage textFrame =
                text(
                        record.repeat(600)
                                + "{\"type\":1,\"target\":\"CW.Last\",\"arguments\":[]}\u001e");
        for (BlazorPackMessage message : List.of(binary, textFrame)) {
            assertEquals("CW.Last", message.getMethod());
            assertEquals(
                    "101 messages were not checked",
                    message.getDecodedData().get("crimsonNotChecked"));
        }
        assertEquals(Set.of("crimson-email"), RegexMatcher.findMatches(binary, emailRule()));
    }

    @Test
    void bracketsInAStringDoNotStopTheParse() {
        BlazorPackMessage message =
                text(
                        "{\"type\":1,\"target\":\"CW.T\",\"arguments\":[\""
                                + ADDRESS
                                + " "
                                + "[".repeat(70)
                                + "\"]}");
        assertEquals("CW.T", message.getMethod());
        assertTrue(message.toDecodedJson().contains(ADDRESS));
    }

    @Test
    void rulesReadARejectedRecord() {
        String deep = "[\"" + ADDRESS + "\"," + "[".repeat(100) + "]".repeat(101);
        BlazorPackMessage message =
                text("{\"type\":1,\"target\":\"CW.T\"}\u001e" + deep + "\u001e");
        assertEquals("CW.T", message.getMethod());
        assertEquals(Set.of("crimson-email"), RegexMatcher.findMatches(message, emailRule()));
    }

    @Test
    void aValueBelowTheDepthLimitIsMarkedAndTheNextValueStays() {
        String deep = "[".repeat(20) + "7" + "]".repeat(20);
        BlazorPackMessage message =
                decoder.decode(
                        frame("[1, {}, null, \"CW.T\", [" + deep + ", \"CW-after\"]]"), false);
        assertTrue(message.toDecodedJson().contains("CW-after"));
        assertTrue(message.getRawPayload().contains("[crimson-truncated depth]"));
        assertThrows(IllegalArgumentException.class, () -> frame(message.getRawPayload()));
    }

    @Test
    void aLargeArrayIsMarkedAndTheNextValueStays() {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        // [1, {}, nil, "CW.T", [array of 200001 nil values, "CW-after"]]
        body.writeBytes(new byte[] {(byte) 0x95, 1, (byte) 0x80, (byte) 0xc0, (byte) 0xa4});
        body.writeBytes("CW.T".getBytes(StandardCharsets.UTF_8));
        body.writeBytes(new byte[] {(byte) 0x92, (byte) 0xdd, 0, 0x03, 0x0d, 0x41});
        for (int i = 0; i < 200_001; i++) {
            body.write(0xc0);
        }
        body.writeBytes(new byte[] {(byte) 0xa8});
        body.writeBytes("CW-after".getBytes(StandardCharsets.UTF_8));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int length = body.size();
        while (length > 0x7f) {
            out.write(length & 0x7f | 0x80);
            length >>>= 7;
        }
        out.write(length);
        out.writeBytes(body.toByteArray());
        BlazorPackMessage message = decoder.decode(out.toByteArray(), false);
        assertTrue(message.getRawPayload().contains("[crimson-truncated 1 items]"));
        assertTrue(message.getRawPayload().contains("CW-after"));
    }

    @Test
    void aJsonPingIsNotTheMainMessage() {
        BlazorPackMessage message =
                text(
                        "{\"type\":1,\"invocationId\":\"CW-1\",\"target\":\"CW.Method\"}\u001e"
                                + "{\"type\":6}\u001e");
        assertEquals("CW.Method", message.getMethod());
        assertEquals("CW-1", message.getInvocationId());
    }

    @Test
    void eachBatchedMessageHasItsOwnRuleLimit() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(frame(call("CW.A", ADDRESS)));
        out.writeBytes(frame(call("CW.B", "c".repeat(5_000))));
        BlazorPackMessage message = decoder.decode(out.toByteArray(), false);
        RegexConfig config = emailRule();
        assertEquals(Set.of("crimson-email"), RegexMatcher.findMatches(message, config));

        // A loaded message has only the saved JSON.
        BlazorPackMessage loaded = new BlazorPackMessage();
        loaded.setPersistedJson(message.toPrettyJson());
        assertEquals(Set.of("crimson-email"), RegexMatcher.findMatches(loaded, config));
    }

    @Test
    void theMatcherAndTheAlertReadPastALongToken() throws Exception {
        ZapHarness zap = new ZapHarness();
        zap.start();
        zap.openChannel(ZapHarness.CHANNEL);
        // The token makes the old fixed read limit too small.
        String input = "a".repeat(2_000) + " " + ADDRESS;
        zap.extension
                .getRegexConfig()
                .setEntries(
                        List.of(new RegexEntry("crimson-email", EMAIL, true, true, true, 3, 3)));

        zap.extension.addDecodedMessage(ZapHarness.message(input));

        verify(zap.alerts, timeout(5000))
                .alertFound(
                        org.mockito.ArgumentMatchers.argThat(a -> ADDRESS.equals(a.getEvidence())),
                        any());
        zap.extension.unload();
    }

    @Test
    void deletedAndDamagedRuleFiles() throws Exception {
        Constant.setZapHome(System.getProperty("crimson.test.zapHome"));
        File file = new File(Constant.getZapHome(), "crimsonblazordecoder/regex-rules.xml");
        File backup = new File(file.getPath() + ".bak");
        try {
            RegexConfig config = new RegexConfig();
            config.setEntries(List.of());
            config.save();
            config.load();
            assertTrue(config.getEntries().isEmpty(), "Deleted rules must not come back");

            Files.writeString(file.toPath(), "<regex-rules><crimson-damaged");
            config.load();
            assertFalse(config.getEntries().isEmpty(), "The defaults stay active");
            assertEquals("<regex-rules><crimson-damaged", Files.readString(file.toPath()));
            config.save();
            assertEquals("<regex-rules><crimson-damaged", Files.readString(backup.toPath()));
        } finally {
            Files.deleteIfExists(file.toPath());
            Files.deleteIfExists(backup.toPath());
        }
    }
}
