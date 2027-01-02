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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonblazordecoder.ui.CrimsonBlazorDecoderPanel;
import java.lang.reflect.Field;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;
import org.zaproxy.zap.utils.I18N;

/** "Send to Server" obeys the ZAP mode and scope. */
class SendModeTest {

    private static final String URL = "wss://crimsonwall.com/_blazor?id=CW-1";
    private static final String HTTPS_URL = "https://crimsonwall.com/_blazor?id=CW-1";
    private static final String TEXT = "{\"type\":6}";

    private final WebSocketProxy proxy = mock(WebSocketProxy.class);
    private ZapHarness zap;

    @BeforeEach
    void start() throws Exception {
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonblazordecoder",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonblazordecoder.resources.Messages", Locale.ENGLISH));
        zap = new ZapHarness();
        OptionsParam options = mock(OptionsParam.class, Mockito.RETURNS_DEEP_STUBS);
        when(zap.model.getOptionsParam()).thenReturn(options);
        zap.start();
        WebSocketChannelDTO channel = new WebSocketChannelDTO();
        channel.setUrl(URL);
        when(proxy.getDTO()).thenReturn(channel);
        when(proxy.getChannelId()).thenReturn(ZapHarness.CHANNEL);
        zap.observer().onStateChange(WebSocketProxy.State.OPEN, proxy);
    }

    @AfterEach
    void stop() {
        Control.getSingleton().setMode(Control.Mode.standard);
        zap.extension.unload();
    }

    private void send() throws Exception {
        zap.extension.sendModifiedPacket(ZapHarness.CHANNEL, TEXT, false);
    }

    private void assertNoSend() throws Exception {
        verify(proxy, never()).sendAndNotify(any(WebSocketMessageDTO.class), any());
    }

    @Test
    void safeModeRefusesTheSend() throws Exception {
        Control.getSingleton().setMode(Control.Mode.safe);
        assertThrows(IllegalStateException.class, this::send);
        assertNoSend();
    }

    @Test
    void protectedModeRefusesAnOutOfScopeSend() throws Exception {
        Control.getSingleton().setMode(Control.Mode.protect);
        assertThrows(IllegalStateException.class, this::send);
        assertNoSend();
    }

    @Test
    void protectedModeSendsToAnInScopeHttpsAddress() throws Exception {
        Control.getSingleton().setMode(Control.Mode.protect);
        when(zap.session.isInScope(HTTPS_URL)).thenReturn(true);
        send();
        verify(proxy).sendAndNotify(any(WebSocketMessageDTO.class), any());
    }

    @Test
    void ruleForEachMode() {
        for (Control.Mode mode : new Control.Mode[] {Control.Mode.standard, Control.Mode.attack}) {
            assertNull(ExtensionCrimsonBlazorDecoder.sendBlockKey(mode, null, url -> false));
        }
        assertEquals(
                "crimsonblazordecoder.modify.send.blocked.safe",
                ExtensionCrimsonBlazorDecoder.sendBlockKey(Control.Mode.safe, URL, url -> true));
        // An unknown URL is refused, even when the scope check accepts all addresses.
        assertEquals(
                "crimsonblazordecoder.modify.send.blocked.scope",
                ExtensionCrimsonBlazorDecoder.sendBlockKey(Control.Mode.protect, null, url -> true));
        assertNull(
                ExtensionCrimsonBlazorDecoder.sendBlockKey(
                        Control.Mode.protect,
                        "ws://crimsonwall.com/CW",
                        "http://crimsonwall.com/CW"::equals));
    }

    @Test
    void panelShowsTheReasonAndEnablesTheButton() throws Exception {
        CrimsonBlazorDecoderPanel[] panel = new CrimsonBlazorDecoderPanel[1];
        SwingUtilities.invokeAndWait(() -> panel[0] = zap.extension.getBlazerPanel());
        zap.extension.getMessageStore().setListener(panel[0]);
        var message = ZapHarness.message("CW-value");
        message.setOutgoing(true);
        message.setRawPayload(TEXT);
        zap.extension.addDecodedMessage(message);
        zap.extension.getMessageStore().awaitIdle(30000);
        SwingUtilities.invokeAndWait(() -> {});

        Control.getSingleton().setMode(Control.Mode.safe);
        JButton button = (JButton) field(panel[0], "sendPacketButton");
        JLabel status = (JLabel) field(panel[0], "modifyStatusLabel");
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        ((JTable) field(panel[0], "messageTable")).setRowSelectionInterval(0, 0);
                    } catch (Exception e) {
                        throw new AssertionError(e);
                    }
                    button.doClick();
                });
        String reason =
                Constant.messages.getString("crimsonblazordecoder.modify.send.blocked.safe");
        ZapHarness.await(() -> reason.equals(status.getText()) && button.isEnabled());

        assertEquals(reason, status.getText());
        assertEquals(true, button.isEnabled());
        assertNoSend();
    }

    private static Object field(CrimsonBlazorDecoderPanel panel, String name) throws Exception {
        Field field = CrimsonBlazorDecoderPanel.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(panel);
    }
}
