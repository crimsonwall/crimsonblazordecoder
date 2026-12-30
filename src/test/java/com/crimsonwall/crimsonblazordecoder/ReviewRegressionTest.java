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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackEncoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.MessagePackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.MessagePackEncoder;
import com.crimsonwall.crimsonblazordecoder.decoder.RenderBatchDecoder;
import com.crimsonwall.crimsonblazordecoder.regex.BoundedCharSequence;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/** Regression tests for the review findings. */
class ReviewRegressionTest {

    private final BlazorPackDecoder decoder = new BlazorPackDecoder();
    private final BlazorPackEncoder encoder = new BlazorPackEncoder();

    private byte[] frame(String json) {
        return encoder.encodeAsBlazerPack(encoder.parseJson(json));
    }

    @Test
    void gateAcceptsShortClientFrames() {
        assertTrue(ExtensionCrimsonBlazorDecoder.isBlazorFrame(frame("[6]"), false));
        assertTrue(
                ExtensionCrimsonBlazorDecoder.isBlazorFrame(
                        frame("[1, {}, null, \"OnRenderCompleted\", [2, null]]"), false));
    }

    @Test
    void deepJsonDoesNotThrowAnError() {
        String deep =
                "{\"type\":1,\"target\":\"T\",\"arguments\":"
                        + "[".repeat(200_000)
                        + "]".repeat(200_000)
                        + "}";
        BlazorPackMessage message =
                decoder.decode(deep.getBytes(StandardCharsets.UTF_8), true);
        assertEquals("UNKNOWN", message.getMessageType().name());
    }

    @Test
    void everyBatchedMessageReachesTheRuleInput() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(frame("[1, {}, null, \"CW.Target\", [\"cw-user@crimsonwall.com\"]]"));
        out.writeBytes(frame("[6]"));
        BlazorPackMessage message = decoder.decode(out.toByteArray(), false);
        assertTrue(message.toDecodedJson().contains("cw-user@crimsonwall.com"));
        assertEquals("CW.Target", message.getMethod());
    }

    @Test
    void longRenderBatchStringsAreComplete() {
        String token = "CW-" + "a".repeat(152);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x9b);
        out.write(0x01);
        out.writeBytes(token.getBytes(StandardCharsets.UTF_8));
        Map<String, Object> result = new RenderBatchDecoder().decode(out.toByteArray());
        assertTrue(((List<?>) result.get("strings")).contains(token), result.toString());
    }

    @Test
    void ruleStillMatchesAfterALongToken() {
        String input = "a".repeat(2_000) + " cw-user@crimsonwall.com";
        Pattern email = Pattern.compile("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}");
        assertTrue(
                email.matcher(
                                new BoundedCharSequence(
                                        input, BoundedCharSequence.limitFor(input.length())))
                        .find());
    }

    @Test
    void cutPacketIsNotSent() {
        String deep = "[".repeat(40) + "]".repeat(40);
        assertThrows(IllegalArgumentException.class, () -> frame(deep));
        assertThrows(
                IllegalArgumentException.class,
                () -> new MessagePackEncoder().encode("x".repeat(600_000)));
    }

    @Test
    void largeValueIsSkippedAndTheNextValueStays() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x92);
        out.write(0xdb);
        out.writeBytes(new byte[] {0, 0x09, 0x27, (byte) 0xc0});
        out.writeBytes("s".repeat(600_000).getBytes(StandardCharsets.UTF_8));
        out.writeBytes(new byte[] {(byte) 0xa3, 'C', 'W', '1'});
        List<?> values = (List<?>) new MessagePackDecoder().decode(out.toByteArray());
        assertEquals("CW1", values.get(1));
    }

    @Test
    void valuesSurviveARoundTrip() {
        byte[] original = {
            (byte) 0x94,
            (byte) 0xce, (byte) 0xb2, (byte) 0xd0, 0x5e, 0x00,
            (byte) 0xcb, 0x3f, (byte) 0xf0, 0, 0, 0, 0, 0, 0,
            (byte) 0xd6, 0x05, 1, 2, 3, 4,
            (byte) 0x81, (byte) 0xa4, '$', 'b', 'i', 'n', (byte) 0xa2, 'C', 'W'
        };
        MessagePackDecoder msgPack = new MessagePackDecoder();
        Object value = msgPack.decode(original);
        Object parsed = encoder.parseJson(msgPack.toJsonString(value));
        assertArrayEquals(original, new MessagePackEncoder().encode(parsed));
    }
}
