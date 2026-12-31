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

import java.awt.Component;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.List;
import javax.swing.JOptionPane;
import javax.swing.JTable;
import javax.swing.SwingWorker;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionPopupMenuItem;
import org.parosproxy.paros.view.View;
import com.crimsonwall.crimsonblazordecoder.ExtensionCrimsonBlazorDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.DecoderUtils;
import com.crimsonwall.crimsonblazordecoder.store.BlazorMessageStore;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;

/**
 * Popup menu item for decoding stored WebSocket messages as Blazor Pack.
 *
 * <p>Provides two actions:
 * <ul>
 *   <li>"Decode as Blazor Pack" — decodes the selected WebSocket message</li>
 *   <li>"Decode All Blazor Frames" — bulk decodes all stored WebSocket messages</li>
 * </ul>
 */
public class DecodeBlazorPopupMenu extends ExtensionPopupMenuItem {

    private static final Logger LOGGER = LogManager.getLogger(DecodeBlazorPopupMenu.class);
    private static final long serialVersionUID = 1L;

    private final ExtensionCrimsonBlazorDecoder extension;
    private final boolean bulkMode;

    /** The old frames that the last bulk decode did not add. */
    private volatile int skippedOld;

    /**
     * Creates a popup menu item for decoding Blazor messages.
     *
     * @param extension the parent extension
     * @param bulkMode if true, decode all messages; if false, decode selected only
     */
    public DecodeBlazorPopupMenu(ExtensionCrimsonBlazorDecoder extension, boolean bulkMode) {
        super(bulkMode
                ? Constant.messages.getString("crimsonblazordecoder.decode.bulk")
                : Constant.messages.getString("crimsonblazordecoder.decode.selected"));
        this.extension = extension;
        this.bulkMode = bulkMode;
        addActionListener(e -> performDecode());
    }

    /**
     * Only enable this menu item when right-clicking inside the WebSocket messages table.
     *
     * <p>Without this override the menu would appear on every ZAP panel (History, Search, etc.),
     * but Blazor Pack decoding only makes sense in the WebSockets tab.
     *
     * @param invoker the component that was right-clicked
     * @return {@code true} if the invoker is the WebSocket messages table
     */
    @Override
    public boolean isEnableForComponent(Component invoker) {
        if (invoker instanceof JTable && "websocket.table".equals(invoker.getName())) {
            return true;
        }
        return false;
    }

    private void performDecode() {
        ExtensionWebSocket wsExt =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionWebSocket.class);
        if (wsExt == null) {
            return;
        }

        BlazorPackDecoder decoder = extension.getDecoder();
        if (decoder == null) {
            return;
        }

        if (bulkMode) {
            decodeAll(decoder, wsExt);
        } else {
            decodeSelected(decoder, wsExt);
        }
    }

    private void decodeSelected(BlazorPackDecoder decoder, ExtensionWebSocket wsExt) {
        // This popup is invoked from the WebSocket messages table. The selected message
        // is retrieved from the WebSocket extension's current selection.
        try {
            List<WebSocketMessageDTO> messages = wsExt.getWebsocketMessages(
                    null, null, null, 0, 0, 0);
            if (messages == null || messages.isEmpty()) {
                showInfo(Constant.messages.getString("crimsonblazordecoder.decode.noselection"));
                return;
            }

            // Decode the last (most recent) message — this matches the typical use case of
            // right-clicking a selected message in the WebSocket tab.
            WebSocketMessageDTO wsMsg = messages.get(messages.size() - 1);
            Object payloadObj = wsMsg.getPayload();
            byte[] payload;
            if (payloadObj instanceof byte[]) {
                payload = (byte[]) payloadObj;
            } else if (payloadObj instanceof String) {
                payload = ((String) payloadObj).getBytes(java.nio.charset.StandardCharsets.UTF_8);
            } else {
                showInfo(Constant.messages.getString("crimsonblazordecoder.decode.noselection"));
                return;
            }

            if (payload.length == 0 || payload.length > DecoderUtils.MAX_PAYLOAD_SIZE) {
                return;
            }

            boolean isTextFrame = wsMsg.getOpcode() == WebSocketMessage.OPCODE_TEXT;
            BlazorPackMessage decoded = decoder.decode(payload, isTextFrame);
            if (decoded != null) {
                WebSocketChannelDTO channel = wsMsg.getChannel();
                if (channel != null) {
                    decoded.setMessageId(channel.getId());
                }
                decoded.setBinary(!isTextFrame);
                decoded.setOutgoing(wsMsg.isOutgoing());
                extension.addDecodedMessage(decoded);

                if (View.isInitialised()) {
                    java.awt.EventQueue.invokeLater(() ->
                            JOptionPane.showMessageDialog(
                                    null,
                                    Constant.messages.getString("crimsonblazordecoder.decode.selected") + ": OK",
                                    Constant.messages.getString("crimsonblazordecoder.decode.dialog.title"),
                                    JOptionPane.INFORMATION_MESSAGE));
                }
            } else {
                if (View.isInitialised()) {
                    java.awt.EventQueue.invokeLater(() ->
                            JOptionPane.showMessageDialog(
                                    null,
                                    "Message could not be decoded as Blazor Pack.",
                                    Constant.messages.getString("crimsonblazordecoder.decode.dialog.title"),
                                    JOptionPane.WARNING_MESSAGE));
                }
            }
        } catch (Exception e) {
            LOGGER.error("Error during selected message decode", e);
        }
    }

    /** Decodes the stored frames on a worker thread. The UI stays usable. */
    private void decodeAll(BlazorPackDecoder decoder, ExtensionWebSocket wsExt) {
        new SwingWorker<int[], Void>() {
            @Override
            protected int[] doInBackground() throws Exception {
                // Read the value before the frames, so that the frames belong to this session.
                long generation = extension.getSessionGeneration();
                List<WebSocketMessageDTO> messages =
                        wsExt.getWebsocketMessages(null, null, null, 0, 0, 0);
                return decodeStored(
                        decoder,
                        messages == null ? Collections.emptyList() : messages,
                        generation);
            }

            @Override
            protected void done() {
                int[] counts;
                try {
                    counts = get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                } catch (ExecutionException e) {
                    LOGGER.error("Error during bulk decode", e.getCause());
                    return;
                }
                LOGGER.info("Bulk decode: {} decoded from {} checked", counts[0], counts[1]);
                String text =
                        Constant.messages.getString(
                                counts[2] == 0
                                        ? "crimsonblazordecoder.decode.bulk.result"
                                        : "crimsonblazordecoder.decode.bulk.stopped",
                                counts[0],
                                counts[1]);
                if (skippedOld > 0) {
                    text +=
                            "\n"
                                    + Constant.messages.getString(
                                            "crimsonblazordecoder.decode.bulk.old", skippedOld);
                }
                showInfo(text);
            }
        }.execute();
    }

    /**
     * Adds the stored Blazor frames that are not in the message list.
     *
     * @param generation the session generation of the frames
     * @return the number of added messages, the number of checked frames, and 1 when a session
     *     change stopped the work
     */
    int[] decodeStored(
            BlazorPackDecoder decoder, List<WebSocketMessageDTO> messages, long generation) {
        // Count the messages that are already in the list.
        Map<String, Integer> known = new HashMap<>();
        BlazorMessageStore store = extension.getMessageStore();
        if (store != null) {
            for (BlazorPackMessage message : store.snapshot()) {
                known.merge(key(message), 1, Integer::sum);
            }
        }
        // Frames up to this time left the list because of a limit. Do not add them again.
        long removedUpTo = store == null ? Long.MIN_VALUE : store.getRemovedUpTo();
        int decodedCount = 0;
        int totalChecked = 0;
        int old = 0;
        skippedOld = 0;
        for (WebSocketMessageDTO wsMsg : messages) {
            Integer opcode = wsMsg.getOpcode();
            if (opcode == null
                    || opcode != WebSocketMessage.OPCODE_TEXT
                            && opcode != WebSocketMessage.OPCODE_BINARY) {
                continue;
            }
            Object payloadObj = wsMsg.getPayload();
            byte[] payload;
            if (payloadObj instanceof byte[]) {
                payload = (byte[]) payloadObj;
            } else if (payloadObj instanceof String) {
                payload = ((String) payloadObj).getBytes(java.nio.charset.StandardCharsets.UTF_8);
            } else {
                continue;
            }
            if (payload.length == 0 || payload.length > DecoderUtils.MAX_PAYLOAD_SIZE) {
                continue;
            }
            totalChecked++;
            boolean isTextFrame = opcode == WebSocketMessage.OPCODE_TEXT;
            // Use the same filter as the live listener.
            if (!ExtensionCrimsonBlazorDecoder.isBlazorFrame(payload, isTextFrame)) {
                continue;
            }
            BlazorPackMessage decoded = decoder.decode(payload, isTextFrame);
            if (decoded == null) {
                continue;
            }
            WebSocketChannelDTO channel = wsMsg.getChannel();
            if (channel != null) {
                decoded.setMessageId(channel.getId());
            }
            decoded.setBinary(!isTextFrame);
            decoded.setOutgoing(Boolean.TRUE.equals(wsMsg.isOutgoing()));
            if (wsMsg.getTimestamp() != null) {
                decoded.setTimestamp(wsMsg.getTimestamp());
            }
            Integer count = known.get(key(decoded));
            if (count != null && count > 0) {
                known.put(key(decoded), count - 1);
                continue;
            }
            // The frame left the list because of a limit, or it is older than such a frame.
            if (wsMsg.getTimestamp() != null && decoded.getTimestamp() <= removedUpTo) {
                skippedOld = ++old;
                continue;
            }
            if (!extension.addDecodedMessage(decoded, generation)) {
                return new int[] {decodedCount, totalChecked, 1};
            }
            decodedCount++;
        }
        return new int[] {decodedCount, totalChecked, 0};
    }

    /** Returns the number of old frames that the last bulk decode did not add. */
    int getSkippedOld() {
        return skippedOld;
    }

    /** Identifies one frame by channel, time, direction and the start of its text. */
    private static String key(BlazorPackMessage message) {
        String raw = message.getRawPayload() == null ? "" : message.getRawPayload();
        return message.getMessageId()
                + "|"
                + message.getTimestamp()
                + "|"
                + message.isOutgoing()
                + "|"
                + raw.substring(0, Math.min(1_000, raw.length())).hashCode();
    }

    private void showInfo(String message) {
        if (View.isInitialised()) {
            JOptionPane.showMessageDialog(
                    null,
                    message,
                    Constant.messages.getString("crimsonblazordecoder.decode.dialog.title"),
                    JOptionPane.INFORMATION_MESSAGE);
        }
    }
}
