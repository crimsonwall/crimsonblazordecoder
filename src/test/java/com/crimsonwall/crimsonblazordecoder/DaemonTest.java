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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.after;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;

/** Bug 3. The API, the alerts and the export work without a UI. */
class DaemonTest {

    private ZapHarness zap;

    @BeforeEach
    void start() throws Exception {
        zap = new ZapHarness();
        zap.start();
        assertTrue(!View.isInitialised());
    }

    private void receive(String value) {
        WebSocketMessage frame = mock(WebSocketMessage.class);
        String text =
                "{\"type\":1,\"target\":\"DispatchEventAsync\",\"arguments\":[\"" + value + "\"]}";
        when(frame.isFinished()).thenReturn(true);
        when(frame.getOpcode()).thenReturn(WebSocketMessage.OPCODE_TEXT);
        when(frame.getPayload()).thenReturn((text + "\u001e").getBytes(StandardCharsets.UTF_8));
        when(frame.getDirection()).thenReturn(WebSocketMessage.Direction.OUTGOING);
        zap.observer().onMessageFrame(ZapHarness.CHANNEL, frame);
    }

    @Test
    void readMethodsAndAlertsWork() throws Exception {
        zap.openChannel(ZapHarness.CHANNEL);

        receive("CW-SECRET-1");
        receive("CW-SECRET-1");
        receive("CW-value-2");

        assertEquals(3, zap.extension.getPanelMessageCount());
        BlazorPackMessage first = zap.extension.getPanelMessages(0, 1).get(0);
        assertNotNull(zap.extension.getPanelMessageById(first.getDbId()));
        // The same evidence on the same channel gives one alert only.
        verify(zap.alerts, timeout(5000)).alertFound(any(), any());
        verify(zap.alerts, after(300).times(1)).alertFound(any(), any());
    }

    @Test
    void exportWorks() throws Exception {
        receive("CW-value-1");
        receive("CW-value-2");
        zap.extension.getPanelMessages(0, 1).get(0).setMarked(true);

        assertEquals(2, exported("all"));
        assertEquals(1, exported("marked"));
        // There are no filters without a UI, so "filtered" gives all messages.
        assertEquals(2, exported("filtered"));
        Files.delete(Path.of(zap.extension.exportMessages("html", "all")));
    }

    private long exported(String scope) throws Exception {
        String file = zap.extension.exportMessages("json", scope);
        assertNotNull(file, "export gave no file");
        String text = Files.readString(Path.of(file));
        Files.delete(Path.of(file));
        return text.lines().filter(line -> line.contains("\"messageType\"")).count();
    }
}
