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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Tests the limits and the worker of the message store. */
class BlazorMessageStoreTest {

    private final List<BlazorPackMessage> checked =
            Collections.synchronizedList(new ArrayList<>());
    private final List<BlazorPackMessage> alerted =
            Collections.synchronizedList(new ArrayList<>());
    private final CountDownLatch release = new CountDownLatch(1);

    /** The matcher waits until the test releases it. This simulates slow rules. */
    private final BlazorMessageStore store =
            new BlazorMessageStore(
                    message -> {
                        try {
                            release.await(20, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        checked.add(message);
                        return Set.of("crimson-rule");
                    },
                    (message, matches) -> alerted.add(message));

    @AfterEach
    void stop() {
        release.countDown();
        store.shutdown();
    }

    private static BlazorPackMessage message(int id) {
        BlazorPackMessage message = new BlazorPackMessage();
        message.setDbId(id);
        return message;
    }

    @Test
    void keepsTheMessageLimit() {
        for (int i = 0; i <= BlazorMessageStore.MAX_MESSAGES; i++) {
            store.add(message(i));
        }

        int removed = BlazorMessageStore.MAX_MESSAGES / 10;
        assertEquals(BlazorMessageStore.MAX_MESSAGES - removed + 1, store.size());
        assertEquals(removed, store.getPage(0, 1).get(0).getDbId());
        assertEquals(1, store.getPage(store.size() - 1, Integer.MAX_VALUE).size());
        assertTrue(store.getPage(-5, -1).isEmpty());
    }

    @Test
    void addDoesNotWaitForSlowRulesAndEachMessageIsCheckedOnce() throws Exception {
        long start = System.currentTimeMillis();
        for (int i = 0; i < 500; i++) {
            store.add(message(i));
        }
        assertTrue(System.currentTimeMillis() - start < 2000);

        release.countDown();
        assertTrue(store.awaitIdle(5000));
        assertEquals(500, checked.size());
        assertEquals(500, alerted.size());
    }

    @Test
    void fullQueueDropsOldChecksOnly() throws Exception {
        int total = BlazorMessageStore.MAX_MESSAGES + 100;
        for (int i = 0; i < total; i++) {
            store.add(message(i));
        }

        release.countDown();
        // The worker holds one check. The queue holds the limit.
        long end = System.currentTimeMillis() + 10000;
        while (checked.size() <= BlazorMessageStore.MAX_MESSAGES
                && System.currentTimeMillis() < end) {
            Thread.sleep(20);
        }
        assertEquals(BlazorMessageStore.MAX_MESSAGES + 1, checked.size());
        assertEquals(total - 1, checked.get(checked.size() - 1).getDbId());
    }

    @Test
    void savedMessagesRaiseNoAlerts() throws Exception {
        release.countDown();

        store.replaceAll(List.of(message(1), message(2)));

        assertTrue(store.awaitIdle(5000));
        assertEquals(2, store.size());
        assertTrue(alerted.isEmpty());
    }

    @Test
    void clearKeepsAlertsAndSessionChangeStopsThem() throws Exception {
        store.add(message(1));
        store.add(message(2));
        store.clear();
        release.countDown();
        assertTrue(store.awaitIdle(5000));
        assertEquals(2, alerted.size());

        store.discardPendingAlerts();
        store.add(message(3));
        assertTrue(store.awaitIdle(5000));
        assertEquals(3, alerted.size());
    }
}
