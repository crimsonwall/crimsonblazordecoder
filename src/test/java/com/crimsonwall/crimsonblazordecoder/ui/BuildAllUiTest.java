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

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonblazordecoder.ZapHarness;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.utils.I18N;

/** Builds each panel and menu of the add-on. It shows no window. */
class BuildAllUiTest {

    @Test
    void allPanelsAndMenusBuild() throws Exception {
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonblazordecoder",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonblazordecoder.resources.Messages", Locale.ENGLISH));
        ZapHarness zap = new ZapHarness();
        // The base panel class reads the view options.
        OptionsParam viewOptions = mock(OptionsParam.class, RETURNS_DEEP_STUBS);
        when(zap.model.getOptionsParam()).thenReturn(viewOptions);
        zap.start();
        try {
            SwingUtilities.invokeAndWait(
                    () -> {
                        assertNotNull(new CrimsonBlazorDecoderPanel(zap.extension));
                        assertNotNull(new OptionsRegexPanel(zap.extension));
                        assertNotNull(new DecodeBlazorPopupMenu(zap.extension, false));
                        assertNotNull(new DecodeBlazorPopupMenu(zap.extension, true));
                    });
        } finally {
            zap.extension.unload();
        }
    }
}
