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
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** Tests that Clear does not drop the alerts of large queued messages. */
class BlazorMessageStoreClearTest {

    @Test
    void clearKeepsTheAlertsOfLargeMessages() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger alerts = new AtomicInteger();
        BlazorMessageStore store =
                new BlazorMessageStore(
                        message -> {
                            try {
                                release.await(20, TimeUnit.SECONDS);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                            }
                            return Set.of("crimson-rule");
                        },
                        (message, matches) -> alerts.incrementAndGet(),
                        4_000_000);
        try {
            for (int i = 0; i < 10; i++) {
                BlazorPackMessage message = new BlazorPackMessage();
                message.addDecodedField("value", "CW-value");
                message.setRawPayload("CW".repeat(90_000));
                store.add(message);
            }
            store.clear();
            release.countDown();
            assertTrue(store.awaitIdle(5000));
            assertEquals(10, alerts.get());
        } finally {
            release.countDown();
            store.shutdown();
        }
    }
}
