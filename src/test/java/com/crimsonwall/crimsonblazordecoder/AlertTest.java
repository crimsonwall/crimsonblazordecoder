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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.zaproxy.zap.extension.alert.ExtensionAlert;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;

/** Bug 1. ZAP must accept the regex alerts. */
class AlertTest {

    private ZapHarness zap;

    @BeforeEach
    void start() throws Exception {
        zap = new ZapHarness();
        zap.start();
    }

    private void raise(String value) {
        zap.extension
                .getAlertHelper()
                .raiseAlertsIfNeeded(
                        ZapHarness.message(value),
                        Set.of(ZapHarness.RULE),
                        zap.extension.getRegexConfig());
    }

    /** Calls the validity rule of the real ZAP alert extension. */
    private static boolean isInvalid(Alert alert) throws Exception {
        Method method = ExtensionAlert.class.getDeclaredMethod("isInvalid", Alert.class);
        method.setAccessible(true);
        return (boolean) method.invoke(null, alert);
    }

    private Alert assertOneValidAlert(HistoryReference handshake) throws Exception {
        ArgumentCaptor<Alert> alert = ArgumentCaptor.forClass(Alert.class);
        ArgumentCaptor<HistoryReference> ref = ArgumentCaptor.forClass(HistoryReference.class);
        verify(zap.alerts, times(1)).alertFound(alert.capture(), ref.capture());
        assertFalse(isInvalid(alert.getValue()), "ZAP rejects this alert");
        assertSame(handshake, ref.getValue());
        return alert.getValue();
    }

    @Test
    void alertForOpenChannelPassesZapRule() throws Exception {
        HistoryReference handshake = zap.openChannel(ZapHarness.CHANNEL);

        raise("CW-SECRET-1");

        Alert alert = assertOneValidAlert(handshake);
        assertEquals(ZapHarness.HANDSHAKE_URI, alert.getUri());
        assertSame(handshake.getHttpMessage(), alert.getMessage());
        assertEquals("CW-SECRET-1", alert.getEvidence());
    }

    @Test
    void alertForClosedChannelUsesSavedHandshake() throws Exception {
        HistoryReference handshake = ZapHarness.handshake();
        WebSocketChannelDTO channel = mock(WebSocketChannelDTO.class);
        when(channel.getHistoryId()).thenReturn(3);
        when(channel.getHandshakeReference()).thenReturn(handshake);
        when(zap.webSocket.getChannels(any())).thenReturn(List.of(channel));

        raise("CW-SECRET-1");

        assertOneValidAlert(handshake);
    }

    @Test
    void alertWithoutHandshakeIsNotMarkedAsRaised() throws Exception {
        raise("CW-SECRET-1");
        verify(zap.alerts, never()).alertFound(any(), any());

        HistoryReference handshake = zap.openChannel(ZapHarness.CHANNEL);
        raise("CW-SECRET-1");
        raise("CW-SECRET-1");

        assertOneValidAlert(handshake);
    }
}
