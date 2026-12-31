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
package com.crimsonwall.crimsonblazordecoder.ui;

import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verify;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;
import org.zaproxy.zap.extension.websocket.ui.WebSocketMessagesViewModel;
import org.zaproxy.zap.extension.websocket.ui.WebSocketMessagesView;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.mockito.ArgumentCaptor;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonblazordecoder.ZapHarness;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackEncoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.store.BlazorMessageStore;
import java.awt.Component;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;
import java.util.Set;
import javax.swing.JComponent;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.utils.I18N;

/** Tests the panel and bulk decode findings of the second review. */
class PanelReviewTest {

    private ZapHarness zap;
    private CrimsonBlazorDecoderPanel panel;

    @BeforeEach
    void start() throws Exception {
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonblazordecoder",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonblazordecoder.resources.Messages", Locale.ENGLISH));
        zap = new ZapHarness();
        OptionsParam options = mock(OptionsParam.class, RETURNS_DEEP_STUBS);
        when(zap.model.getOptionsParam()).thenReturn(options);
        zap.start();
        SwingUtilities.invokeAndWait(() -> panel = zap.extension.getBlazerPanel());
        zap.extension.getMessageStore().setListener(panel);
    }

    /** Releases the messages. The test JVM has a small heap. */
    @AfterEach
    void stop() {
        zap.extension.unload();
    }

    private void settle() throws Exception {
        zap.extension.getMessageStore().awaitIdle(30000);
        SwingUtilities.invokeAndWait(() -> {});
    }

    private Object field(String name) throws Exception {
        Field field = CrimsonBlazorDecoderPanel.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(panel);
    }

    private static BlazorPackMessage outgoing(String value) {
        BlazorPackMessage message = ZapHarness.message(value);
        message.setOutgoing(true);
        message.setRawPayload("[\"" + value + "\"]");
        return message;
    }

    @Test
    void aRemovalOfOldRowsKeepsTheUserText() throws Exception {
        List<BlazorPackMessage> added = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            added.add(outgoing("CW-value-" + i));
            zap.extension.addDecodedMessage(added.get(i));
        }
        settle();
        JTable table = (JTable) field("messageTable");
        JTextArea modify = (JTextArea) field("modifyView");
        JTextArea notes = (JTextArea) field("notesArea");
        SwingUtilities.invokeAndWait(
                () -> {
                    table.setRowSelectionInterval(1, 1);
                    modify.setText("CW-EDIT");
                    notes.setText("CW-note");
                });

        panel.messagesRemoved(List.of(added.get(0)));
        settle();

        assertEquals(2, table.getRowCount());
        assertEquals("CW-EDIT", modify.getText());
        assertEquals("CW-note", notes.getText());
    }

    @Test
    void rowsThatAreNotAtTheStartAreRemoved() throws Exception {
        List<BlazorPackMessage> added = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            added.add(ZapHarness.message(i == 4 ? "CW-SECRET-1" : "CW-value"));
            zap.extension.addDecodedMessage(added.get(i));
        }
        settle();

        panel.messagesRemoved(List.of(added.get(1), added.get(3)));
        settle();

        assertEquals(3, ((JTable) field("messageTable")).getRowCount());
        assertEquals(Set.of(2), field("regexMatchedRows"));
    }

    @Test
    void tableCellsDoNotRenderHtml() throws Exception {
        zap.extension.addDecodedMessage(ZapHarness.message("CW-value"));
        settle();
        JTable table = (JTable) field("messageTable");
        Component cell = table.prepareRenderer(table.getCellRenderer(0, 3), 0, 3);
        assertEquals(Boolean.TRUE, ((JComponent) cell).getClientProperty("html.disable"));
    }

    private static WebSocketMessageDTO stored(long time, byte[] payload) {
        WebSocketChannelDTO channel = new WebSocketChannelDTO();
        channel.setId(ZapHarness.CHANNEL);
        WebSocketMessageDTO dto = new WebSocketMessageDTO(channel);
        dto.setOpcode(WebSocketMessage.OPCODE_BINARY);
        dto.setPayload(payload);
        dto.setOutgoing(false);
        dto.setTimestamp(time);
        return dto;
    }

    private static byte[] blazorFrame() {
        BlazorPackEncoder encoder = new BlazorPackEncoder();
        return encoder.encodeAsBlazerPack(
                encoder.parseJson("[1, {}, null, \"CW.Target\", [\"CW-value\"]]"));
    }

    private int[] decodeAll(List<WebSocketMessageDTO> frames, long generation) {
        return new DecodeBlazorPopupMenu(zap.extension)
                .decodeStored(new BlazorPackDecoder(), frames, generation);
    }

    @Test
    void bulkDecodeUsesTheFilterAndSkipsStoredFrames() throws Exception {
        List<WebSocketMessageDTO> frames =
                List.of(stored(1, blazorFrame()), stored(2, new byte[] {1, 2, 3}));
        long generation = zap.extension.getSessionGeneration();
        assertArrayEquals(new int[] {1, 2, 0}, decodeAll(frames, generation));
        assertArrayEquals(new int[] {0, 2, 0}, decodeAll(frames, generation));
    }

    @Test
    void bulkDecodeStopsAfterASessionChange() throws Exception {
        long generation = zap.extension.getSessionGeneration();
        zap.changeSession(ZapHarness.newDbName(), 2);

        int[] counts = decodeAll(List.of(stored(1, blazorFrame())), generation);

        assertArrayEquals(new int[] {0, 1, 1}, counts);
        assertEquals(0, zap.rows());
        assertEquals(0, zap.extension.getPanelMessageCount());
    }

    @Test
    void bulkDecodeDoesNotAddRemovedFramesAgain() throws Exception {
        // The panel is not necessary for this test. It makes the test slow.
        zap.extension.getMessageStore().setListener(null);
        byte[] payload = blazorFrame();
        // Fill the store without the database, so that the oldest messages leave.
        for (int i = 0; i <= BlazorMessageStore.MAX_MESSAGES; i++) {
            BlazorPackMessage message = ZapHarness.message("CW-value");
            message.setTimestamp(i + 1);
            zap.extension.getMessageStore().add(message);
        }

        // This frame is as old as a removed message.
        int[] counts = decodeAll(List.of(stored(1, payload)), zap.extension.getSessionGeneration());

        assertEquals(0, counts[0]);
    }

    @Test
    void bulkDecodeCountsTheOldFramesThatItSkips() throws Exception {
        zap.extension.getMessageStore().setListener(null);
        for (int i = 0; i <= BlazorMessageStore.MAX_MESSAGES; i++) {
            BlazorPackMessage message = ZapHarness.message("CW-value");
            message.setTimestamp(i + 1);
            zap.extension.getMessageStore().add(message);
        }
        DecodeBlazorPopupMenu menu = new DecodeBlazorPopupMenu(zap.extension);

        menu.decodeStored(
                new BlazorPackDecoder(),
                List.of(stored(1, blazorFrame())),
                zap.extension.getSessionGeneration());

        assertEquals(1, menu.getSkippedOld());
    }

    // The user selects a row. The newest message must not replace that row.
    @Test
    void decodeSelectedDecodesTheSelectedRowOnly() throws Exception {
        zap.extension.getMessageStore().setListener(null);
        WebSocketMessagesViewModel model = mock(WebSocketMessagesViewModel.class);
        when(model.getRowCount()).thenReturn(2);
        when(model.getColumnCount()).thenReturn(1);
        doReturn(Object.class).when(model).getColumnClass(0);
        when(model.getDTO(0)).thenReturn(stored(1111, blazorFrame()));
        when(model.getDTO(1)).thenReturn(stored(2222, blazorFrame()));
        JTable table = new JTable(model);
        table.setName(WebSocketMessagesView.PANEL_NAME);
        table.setRowSelectionInterval(0, 0);
        DecodeSelectedPopupMenu menu = new DecodeSelectedPopupMenu(zap.extension);

        assertTrue(menu.isEnableForComponent(table));
        menu.doClick();

        List<BlazorPackMessage> messages = zap.extension.getMessageStore().snapshot();
        assertEquals(1, messages.size());
        assertEquals(1111, messages.get(0).getTimestamp());
    }

    // The WebSocket add-on fails on null criteria. A payload limit would cut long frames.
    @Test
    void decodeAllAsksForEveryFrameWithItsFullPayload() throws Exception {
        ExtensionWebSocket ws = mock(ExtensionWebSocket.class);

        DecodeBlazorPopupMenu.readAll(ws);

        ArgumentCaptor<WebSocketMessageDTO> criteria =
                ArgumentCaptor.forClass(WebSocketMessageDTO.class);
        verify(ws)
                .getWebsocketMessages(
                        criteria.capture(),
                        isNull(),
                        isNull(),
                        eq(0),
                        eq(Integer.MAX_VALUE),
                        eq(-1));
        // The query reads these fields. Each one must be empty, not absent.
        assertNull(criteria.getValue().getChannel().getId());
        assertNull(criteria.getValue().isOutgoing());
    }
}
