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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonblazordecoder.ZapHarness;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessageType;
import com.crimsonwall.crimsonblazordecoder.store.BlazorMessageStore;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.Set;
import javax.swing.JCheckBox;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.utils.I18N;

/** Tests that the panel shows what the store tells it. */
class PanelTest {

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
        // The base panel class reads the view options.
        OptionsParam options = mock(OptionsParam.class, RETURNS_DEEP_STUBS);
        when(zap.model.getOptionsParam()).thenReturn(options);
        zap.start();
        SwingUtilities.invokeAndWait(() -> panel = zap.extension.getBlazerPanel());
        zap.extension.getMessageStore().setListener(panel);
    }

    private void settle() throws Exception {
        assertTrue(zap.extension.getMessageStore().awaitIdle(30000));
        SwingUtilities.invokeAndWait(() -> {});
    }

    private Object field(String name) throws Exception {
        Field field = CrimsonBlazorDecoderPanel.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(panel);
    }

    @Test
    void rowStateStaysCorrectWhenOldRowsAreRemoved() throws Exception {
        int limit = BlazorMessageStore.MAX_MESSAGES;
        // Put a marked match and a correlated pair near the end of the first block.
        int marked = limit - 10;
        for (int i = 0; i <= limit; i++) {
            BlazorPackMessage message =
                    ZapHarness.message(i == marked ? "CW-SECRET-1" : "CW-value");
            message.setMarked(i == marked);
            if (i == marked + 1 || i == marked + 2) {
                message.setInvocationId("CW-7");
                message.setMessageType(
                        i == marked + 1
                                ? BlazorPackMessageType.JS_INTEROP
                                : BlazorPackMessageType.COMPLETION);
            }
            zap.extension.getMessageStore().add(message);
        }
        settle();

        int row = marked - limit / 10;
        assertEquals(zap.extension.getPanelMessageCount(), ((JTable) field("messageTable")).getRowCount());
        assertEquals(Set.of(row), field("markedRows"));
        assertEquals(Set.of(row), field("regexMatchedRows"));
        assertEquals(Map.of(row + 1, row + 2, row + 2, row + 1), field("correlatedRows"));
    }

    @Test
    void filteredExportUsesTheTableFilters() throws Exception {
        zap.extension.addDecodedMessage(ZapHarness.message("CW-SECRET-1"));
        zap.extension.addDecodedMessage(ZapHarness.message("CW-value-2"));
        settle();
        JCheckBox regexOnly = (JCheckBox) field("regexHitsCheckbox");
        SwingUtilities.invokeAndWait(regexOnly::doClick);

        String file = zap.extension.exportMessages("json", "filtered");
        String text = Files.readString(Path.of(file));
        Files.delete(Path.of(file));

        assertTrue(text.contains("CW-SECRET-1"));
        assertTrue(!text.contains("CW-value-2"));
    }

    @Test
    void savedMessagesShowMarksMatchesAndCorrelation() throws Exception {
        BlazorPackMessage call = ZapHarness.message("CW-SECRET-1");
        call.setInvocationId("CW-9");
        call.setMarked(true);
        BlazorPackMessage result = ZapHarness.message("CW-value-2");
        result.setInvocationId("CW-9");
        result.setMessageType(BlazorPackMessageType.COMPLETION);
        zap.extension.addDecodedMessage(call);
        zap.extension.addDecodedMessage(result);
        settle();
        assertEquals(0, call.getDbId(), "HSQLDB identity values start at 0");

        zap.changeSession(ZapHarness.newDbName(), 2);
        settle();
        assertEquals(0, ((JTable) field("messageTable")).getRowCount());
        zap.changeSession(zap.dbName(), 3);
        settle();

        zap.extension.clearDecodedMessages();
        settle();
        assertEquals(0, ((JTable) field("messageTable")).getRowCount());
        assertEquals(Set.of(), field("markedRows"));

        List<BlazorPackMessage> saved = List.of(call, result);
        zap.extension.getMessageStore().replaceAll(saved);
        settle();
        assertEquals(Set.of(0), field("markedRows"));
        assertEquals(Set.of(0), field("regexMatchedRows"));
        assertEquals(Map.of(0, 1, 1, 0), field("correlatedRows"));
    }
}
