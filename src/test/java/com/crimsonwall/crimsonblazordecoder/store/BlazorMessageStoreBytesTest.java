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
package com.crimsonwall.crimsonblazordecoder.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import java.util.Collections;
import org.junit.jupiter.api.Test;

/** The store must stay inside its byte limit. */
class BlazorMessageStoreBytesTest {

    @Test
    void oldMessagesLeaveWhenTheByteLimitIsReached() {
        BlazorMessageStore store =
                new BlazorMessageStore(
                        m -> Collections.emptySet(), (m, s) -> {}, 100_000);
        try {
            BlazorPackMessage last = null;
            for (int i = 0; i < 20; i++) {
                last = new BlazorPackMessage();
                last.setRawPayload("CW".repeat(10_000));
                store.add(last);
            }
            assertEquals(2, store.size());
            assertSame(last, store.snapshot().get(1));
        } finally {
            store.shutdown();
        }
    }
}
