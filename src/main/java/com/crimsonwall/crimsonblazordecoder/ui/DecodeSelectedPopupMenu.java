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

import com.crimsonwall.crimsonblazordecoder.ExtensionCrimsonBlazorDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.DecoderUtils;
import java.nio.charset.StandardCharsets;
import javax.swing.JOptionPane;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.View;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.ui.WebSocketMessagesPopupMenuItem;
import org.zaproxy.zap.extension.websocket.ui.WebSocketMessagesView;

/**
 * Popup menu item "Decode as Blazor Pack". It decodes the message that the user selects. The item
 * is enabled only when one row is selected.
 */
public class DecodeSelectedPopupMenu extends WebSocketMessagesPopupMenuItem {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(DecodeSelectedPopupMenu.class);

    private final transient ExtensionCrimsonBlazorDecoder extension;

    /**
     * Creates the menu item.
     *
     * @param extension the parent extension
     */
    public DecodeSelectedPopupMenu(ExtensionCrimsonBlazorDecoder extension) {
        super(Constant.messages.getString("crimsonblazordecoder.decode.selected"));
        this.extension = extension;
    }

    @Override
    protected String getMenuText() {
        // The parent constructor already set the text.
        return getText();
    }

    @Override
    protected String getInvokerName() {
        return WebSocketMessagesView.PANEL_NAME;
    }

    @Override
    protected void performAction() {
        // The WebSocket add-on reads this message again, with its full payload.
        WebSocketMessageDTO message = getSelectedMessageDTO();
        if (message == null) {
            show(
                    Constant.messages.getString("crimsonblazordecoder.decode.noselection"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        try {
            if (decode(message)) {
                show(
                        Constant.messages.getString("crimsonblazordecoder.decode.selected")
                                + ": OK",
                        JOptionPane.INFORMATION_MESSAGE);
            } else {
                show(
                        "Message could not be decoded as Blazor Pack.",
                        JOptionPane.WARNING_MESSAGE);
            }
        } catch (RuntimeException e) {
            LOGGER.error("Error during selected message decode", e);
        }
    }

    /** Decodes one message and adds it to the list. Returns false when it cannot decode it. */
    private boolean decode(WebSocketMessageDTO message) {
        BlazorPackDecoder decoder = extension.getDecoder();
        Object value = message.getPayload();
        byte[] payload;
        if (value instanceof byte[] bytes) {
            payload = bytes;
        } else if (value instanceof String text) {
            payload = text.getBytes(StandardCharsets.UTF_8);
        } else {
            return false;
        }
        if (decoder == null
                || payload.length == 0
                || payload.length > DecoderUtils.MAX_PAYLOAD_SIZE) {
            return false;
        }
        boolean isTextFrame =
                Integer.valueOf(WebSocketMessage.OPCODE_TEXT).equals(message.getOpcode());
        BlazorPackMessage decoded = decoder.decode(payload, isTextFrame);
        if (decoded == null) {
            return false;
        }
        WebSocketChannelDTO channel = message.getChannel();
        if (channel != null && channel.getId() != null) {
            decoded.setMessageId(channel.getId());
        }
        decoded.setBinary(!isTextFrame);
        decoded.setOutgoing(Boolean.TRUE.equals(message.isOutgoing()));
        // Keep the frame time. "Decode All" then knows that the list has this frame.
        if (message.getTimestamp() != null) {
            decoded.setTimestamp(message.getTimestamp());
        }
        extension.addDecodedMessage(decoded);
        return true;
    }

    private static void show(String text, int type) {
        if (View.isInitialised()) {
            JOptionPane.showMessageDialog(
                    null,
                    text,
                    Constant.messages.getString("crimsonblazordecoder.decode.dialog.title"),
                    type);
        }
    }
}
