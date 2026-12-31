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

/** Tests the memory limit of the queued checks and the load of saved messages. */
class BlazorMessageStoreQueueTest {

    private final CountDownLatch release = new CountDownLatch(1);

    /** The matcher waits until the test releases it. The byte limit is small. */
    private final BlazorMessageStore store =
            new BlazorMessageStore(
                    message -> {
                        try {
                            release.await(20, TimeUnit.SECONDS);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return Collections.emptySet();
                    },
                    (message, matches) -> {},
                    100_000);

    @AfterEach
    void stop() {
        release.countDown();
        store.shutdown();
    }

    private static BlazorPackMessage large(int id) {
        BlazorPackMessage message = new BlazorPackMessage();
        message.setDbId(id);
        message.setRawPayload("CW".repeat(10_000));
        return message;
    }

    @Test
    void queuedChecksDoNotKeepRemovedMessages() {
        for (int i = 0; i < 500; i++) {
            store.add(large(i));
        }
        // Only the two messages in the store can have a queued check.
        assertTrue(store.queuedTasks() <= 2, "queued: " + store.queuedTasks());
    }

    @Test
    void theLoadSkipsMessagesThatTheStoreRemoved() throws Exception {
        List<BlazorPackMessage> shown = Collections.synchronizedList(new ArrayList<>());
        store.setListener(
                new BlazorMessageStore.Listener() {
                    @Override
                    public void messageAdded(BlazorPackMessage m, Set<String> matches) {
                        shown.add(m);
                    }

                    @Override
                    public void messagesReplaced(
                            List<BlazorPackMessage> messages, List<Set<String>> matches) {
                        assertEquals(messages.size(), matches.size());
                        shown.addAll(messages);
                    }

                    @Override
                    public void messagesCleared() {
                        shown.clear();
                    }

                    @Override
                    public void messagesRemoved(List<BlazorPackMessage> removed) {
                        shown.removeAll(removed);
                    }
                });
        store.replaceAll(List.of(large(1), large(2)));
        store.add(large(3));
        store.add(large(4));
        release.countDown();
        assertTrue(store.awaitIdle(5000));
        assertEquals(store.snapshot(), shown);
    }
}
