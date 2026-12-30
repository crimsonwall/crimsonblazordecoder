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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import org.junit.jupiter.api.Test;

/** Bug 2. The extension saves messages and loads them again. */
class PersistenceTest {

    @Test
    void messagesAreSavedAtStartup() throws Exception {
        ZapHarness zap = new ZapHarness();
        zap.start();

        zap.extension.addDecodedMessage(ZapHarness.message("CW-value-1"));

        assertEquals(1, zap.rows());
    }

    @Test
    void savedMessagesLoadAtStartupWithoutDuplicatesOrAlerts() throws Exception {
        ZapHarness zap = new ZapHarness();
        zap.start();
        zap.openChannel(ZapHarness.CHANNEL);
        BlazorPackMessage first = ZapHarness.message("CW-SECRET-1");
        zap.extension.addDecodedMessage(first);
        zap.extension.addDecodedMessage(ZapHarness.message("CW-value-2"));
        ZapHarness.await(() -> zap.extension.getPanelMessageCount() == 2);
        zap.extension.getTableBlazorMessage().updateMark(first.getDbId(), true);
        zap.extension.getTableBlazorMessage().updateNotes(first.getDbId(), "CW-note");
        // The first run raises one alert. Wait for it before the next step.
        Thread.sleep(300);
        zap.extension.unload();
        clearInvocations(zap.alerts);

        zap.listeners.clear();
        zap.start();

        assertEquals(2, zap.extension.getPanelMessageCount());
        assertEquals(2, zap.rows());
        BlazorPackMessage loaded = zap.extension.getPanelMessageById(first.getDbId());
        assertTrue(loaded.isMarked());
        assertEquals("CW-note", loaded.getNotes());
        assertEquals("crimson-method", loaded.getMethod());
        assertTrue(loaded.toPrettyJson().contains("\"value\": \"CW-SECRET-1\""));
        assertTrue(loaded.toDecodedJson().contains("\"value\": \"CW-SECRET-1\""));
        Thread.sleep(300);
        verify(zap.alerts, never()).alertFound(any(), any());
    }

    @Test
    void sessionChangeReplacesMemoryAndKeepsRows() throws Exception {
        ZapHarness zap = new ZapHarness();
        zap.start();
        String first = zap.dbName();
        zap.extension.addDecodedMessage(ZapHarness.message("CW-value-1"));

        zap.changeSession(ZapHarness.newDbName(), 2);
        assertEquals(0, zap.extension.getPanelMessageCount());
        zap.extension.addDecodedMessage(ZapHarness.message("CW-value-2"));
        zap.extension.addDecodedMessage(ZapHarness.message("CW-value-3"));
        assertEquals(2, zap.rows());

        zap.changeSession(first, 1);
        assertEquals(1, zap.extension.getPanelMessageCount());
        assertEquals(1, zap.rows());
    }

    @Test
    void sessionSaveKeepsTheSameMessages() throws Exception {
        ZapHarness zap = new ZapHarness();
        zap.start();
        BlazorPackMessage message = ZapHarness.message("CW-value-1");
        zap.extension.addDecodedMessage(message);

        // A save closes the database and opens a copy. The session ID does not change.
        zap.changeSession(zap.dbName(), 1);
        zap.changeSession(zap.dbName(), 1);

        assertEquals(1, zap.extension.getPanelMessageCount());
        assertTrue(zap.extension.getPanelMessages(0, 1).get(0) == message);
        assertEquals(1, zap.listeners.size());
        assertEquals(1, zap.rows());
    }

    @Test
    void oldRowsArePurgedAtTheLimit() throws Exception {
        ZapHarness zap = new ZapHarness();
        zap.start();

        for (int i = 0; i <= 10000; i++) {
            zap.extension.addDecodedMessage(ZapHarness.message("CW-value"));
        }

        assertEquals(9000, zap.rows());
    }
}
