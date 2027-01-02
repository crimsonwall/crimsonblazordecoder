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

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Set;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.SiteMap;

/**
 * A "Save as" copy has the session ID of the original. The alerts that were raised in the copy must
 * not stop the alerts of the original.
 */
class CopiedSessionTest {

    private ZapHarness zap;

    private void raise() throws Exception {
        zap.openChannel(ZapHarness.CHANNEL);
        zap.extension
                .getAlertHelper()
                .raiseAlertsIfNeeded(
                        ZapHarness.message("CW-SECRET-1"),
                        Set.of(ZapHarness.RULE),
                        zap.extension.getRegexConfig());
    }

    /** Does the steps of ZAP. A new tree means that ZAP opened a session. */
    private void change(boolean open) {
        for (SessionChangedListener l : zap.hook.getSessionListenerList()) {
            l.sessionAboutToChange(null);
        }
        zap.listeners.clear();
        if (open) {
            SiteMap tree = mock(SiteMap.class);
            when(zap.session.getSiteTree()).thenReturn(tree);
        }
        zap.extension.databaseOpen(zap.db);
        for (SessionChangedListener l : zap.hook.getSessionListenerList()) {
            l.sessionChanged(zap.session);
        }
    }

    @Test
    void anOpenWithTheSameIdStartsAgain() throws Exception {
        zap = new ZapHarness();
        zap.start();
        raise();
        // "Save as" keeps the data. The same alert is not raised again.
        change(false);
        raise();
        verify(zap.alerts, times(1)).alertFound(any(), any());
        change(true);
        raise();
        verify(zap.alerts, times(2)).alertFound(any(), any());
    }
}
