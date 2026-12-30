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

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BiConsumer;
import java.util.function.Function;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Holds the decoded messages. This class has no UI code, so it also works in daemon mode.
 *
 * <p>All methods are thread-safe. One background thread does the regex checks and raises the
 * alerts. The work queue has a fixed size. The proxy thread does not wait for the queue.
 */
public class BlazorMessageStore {

    /** The maximum number of messages in memory. */
    public static final int MAX_MESSAGES = 10000;

    /** The maximum size of all messages in memory. */
    public static final long MAX_BYTES = 200L * 1024 * 1024;

    private static final Logger LOGGER = LogManager.getLogger(BlazorMessageStore.class);

    /** How long {@link #shutdown()} waits for the worker thread. */
    private static final long SHUTDOWN_WAIT_MS = 2000;

    /**
     * Receives changes to the store.
     *
     * <p>The store calls these methods while it holds its lock. This keeps the calls in order. An
     * implementation must return quickly and must not wait for another thread.
     */
    public interface Listener {
        /** A new message passed the regex check. */
        void messageAdded(BlazorPackMessage message, Set<String> matches);

        /** The store loaded a new list of messages. The two lists have the same size. */
        void messagesReplaced(List<BlazorPackMessage> messages, List<Set<String>> matches);

        /** The store removed all messages. */
        void messagesCleared();

        /** The store removed the oldest messages to stay in its limits. */
        default void messagesRemoved(List<BlazorPackMessage> removed) {}
    }

    private final Function<BlazorPackMessage, Set<String>> matcher;
    private final BiConsumer<BlazorPackMessage, Set<String>> alerter;
    private final ThreadPoolExecutor worker;

    /** Guarded by {@code this}. */
    private final List<BlazorPackMessage> messages = new ArrayList<>();

    /** The size of each message in memory. Guarded by {@code this}. */
    private final Map<BlazorPackMessage, Long> sizes = new HashMap<>();

    /** The sum of all sizes. Guarded by {@code this}. */
    private long totalBytes;

    private final long maxBytes;

    /** Guarded by {@code this}. */
    private Listener listener;

    /** Changes when the message list is cleared or replaced. Guarded by {@code this}. */
    private long viewGeneration;

    /** Changes when queued messages must not raise alerts. */
    private volatile long alertGeneration;

    /** True after the first dropped check. This stops repeated warnings. */
    private volatile boolean dropReported;

    /**
     * Creates an empty store.
     *
     * @param matcher returns the names of the rules that match a message
     * @param alerter raises the alerts for a message that has matches
     */
    public BlazorMessageStore(
            Function<BlazorPackMessage, Set<String>> matcher,
            BiConsumer<BlazorPackMessage, Set<String>> alerter) {
        this(matcher, alerter, MAX_BYTES);
    }

    /** Creates a store with its own byte limit. Tests use this constructor. */
    BlazorMessageStore(
            Function<BlazorPackMessage, Set<String>> matcher,
            BiConsumer<BlazorPackMessage, Set<String>> alerter,
            long maxBytes) {
        this.maxBytes = maxBytes;
        this.matcher = matcher;
        this.alerter = alerter;
        this.worker =
                new ThreadPoolExecutor(
                        1,
                        1,
                        0,
                        TimeUnit.MILLISECONDS,
                        new LinkedBlockingQueue<>(MAX_MESSAGES),
                        r -> {
                            Thread t = new Thread(r, "CrimsonBlazorDecoder-Regex");
                            t.setDaemon(true);
                            return t;
                        },
                        dropOldestCheck());
    }

    /**
     * Makes room in a full queue. It drops the oldest check. The store holds at most the same
     * number of messages, so the store has already removed that message.
     */
    private RejectedExecutionHandler dropOldestCheck() {
        return (task, executor) -> {
            if (executor.isShutdown()) {
                return;
            }
            for (Runnable queued : executor.getQueue()) {
                if (queued instanceof CheckTask && executor.getQueue().remove(queued)) {
                    if (!dropReported) {
                        dropReported = true;
                        LOGGER.warn("Regex queue is full. Some old messages get no regex check.");
                    }
                    break;
                }
            }
            executor.execute(task);
        };
    }

    /**
     * Sets the object that receives changes.
     *
     * @param listener the listener, or null
     */
    public synchronized void setListener(Listener listener) {
        this.listener = listener;
    }

    /**
     * Adds one new message and queues its regex check.
     *
     * @param message the decoded message
     */
    public synchronized void add(BlazorPackMessage message) {
        if (messages.size() >= MAX_MESSAGES) {
            // Remove 10% at one time. This decreases the cost of the list shift.
            removeOldest(MAX_MESSAGES / 10);
        }
        messages.add(message);
        account(message);
        trimToByteLimit();
        worker.execute(new CheckTask(message, viewGeneration, alertGeneration));
    }

    private void account(BlazorPackMessage message) {
        long size = message.estimatedBytes();
        sizes.put(message, size);
        totalBytes += size;
    }

    /** Removes the oldest messages until the size fits. The newest message stays. */
    private void trimToByteLimit() {
        long size = totalBytes;
        int count = 0;
        while (size > maxBytes && count < messages.size() - 1) {
            size -= sizes.get(messages.get(count));
            count++;
        }
        if (count > 0) {
            removeOldest(count);
        }
    }

    private void removeOldest(int count) {
        List<BlazorPackMessage> oldest = messages.subList(0, count);
        List<BlazorPackMessage> removed = new ArrayList<>(oldest);
        oldest.clear();
        for (BlazorPackMessage message : removed) {
            Long size = sizes.remove(message);
            totalBytes -= size == null ? 0 : size;
        }
        if (listener != null) {
            listener.messagesRemoved(removed);
        }
    }

    /**
     * Replaces all messages with saved messages. Saved messages raise no alerts.
     *
     * <p>A message object that is already in the store stays in the store. The call does nothing
     * when the list does not change.
     *
     * @param saved the saved messages, oldest first
     */
    public synchronized void replaceAll(List<BlazorPackMessage> saved) {
        Map<Integer, BlazorPackMessage> current = new HashMap<>();
        for (BlazorPackMessage message : messages) {
            if (message.getDbId() >= 0) {
                current.put(message.getDbId(), message);
            }
        }

        int first = Math.max(0, saved.size() - MAX_MESSAGES);
        List<BlazorPackMessage> next = new ArrayList<>(saved.size() - first);
        for (BlazorPackMessage message : saved.subList(first, saved.size())) {
            BlazorPackMessage old = current.get(message.getDbId());
            next.add(old != null && isSameFrame(old, message) ? old : message);
        }

        // BlazorPackMessage uses identity equality, so this compares the objects.
        if (next.equals(messages)) {
            return;
        }

        messages.clear();
        sizes.clear();
        totalBytes = 0;
        for (BlazorPackMessage message : next) {
            messages.add(message);
            account(message);
        }
        trimToByteLimit();
        next = new ArrayList<>(messages);
        viewGeneration++;
        if (listener != null) {
            listener.messagesCleared();
            if (!next.isEmpty()) {
                worker.execute(new LoadTask(next, viewGeneration));
            }
        }
    }

    private static boolean isSameFrame(BlazorPackMessage a, BlazorPackMessage b) {
        return a.getTimestamp() == b.getTimestamp()
                && a.getMessageId() == b.getMessageId()
                && a.getMessageType() == b.getMessageType()
                && a.isOutgoing() == b.isOutgoing();
    }

    /** Removes all messages from memory. Queued messages still raise their alerts. */
    public synchronized void clear() {
        messages.clear();
        sizes.clear();
        totalBytes = 0;
        viewGeneration++;
        if (listener != null) {
            listener.messagesCleared();
        }
    }

    /** Stops alerts for queued messages. Call this when a different session opens. */
    public void discardPendingAlerts() {
        alertGeneration++;
    }

    /**
     * Returns one page of messages.
     *
     * @param offset the first position
     * @param count the maximum number of messages
     * @return a copy of the page
     */
    public synchronized List<BlazorPackMessage> getPage(int offset, int count) {
        int from = Math.max(0, Math.min(offset, messages.size()));
        int to = (int) Math.min((long) from + Math.max(0, count), messages.size());
        return new ArrayList<>(messages.subList(from, to));
    }

    /** Returns a copy of all messages, oldest first. */
    public synchronized List<BlazorPackMessage> snapshot() {
        return new ArrayList<>(messages);
    }

    /**
     * Returns the message with a database ID.
     *
     * @param dbId the database row ID
     * @return the message, or null
     */
    public synchronized BlazorPackMessage findByDbId(int dbId) {
        for (BlazorPackMessage message : messages) {
            if (message.getDbId() == dbId) {
                return message;
            }
        }
        return null;
    }

    /** Returns the number of messages in memory. */
    public synchronized int size() {
        return messages.size();
    }

    /**
     * Waits until the worker completes the queued work. Tests use this method.
     *
     * @param timeoutMs the maximum wait
     * @return true when the queued work is complete
     * @throws InterruptedException if the thread is interrupted
     */
    public boolean awaitIdle(long timeoutMs) throws InterruptedException {
        try {
            worker.submit(() -> {}).get(timeoutMs, TimeUnit.MILLISECONDS);
            return true;
        } catch (ExecutionException | TimeoutException e) {
            return false;
        }
    }

    /** Stops the worker thread and drops the queued work. */
    public void shutdown() {
        setListener(null);
        discardPendingAlerts();
        // Do not interrupt the worker. An interrupt can damage an open database file.
        worker.shutdown();
        worker.getQueue().clear();
        try {
            worker.awaitTermination(SHUTDOWN_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Returns the regex matches of a message. An error gives an empty set. */
    private Set<String> match(BlazorPackMessage message) {
        try {
            return matcher.apply(message);
        } catch (RuntimeException | StackOverflowError e) {
            LOGGER.warn("Regex check failed", e);
            return Collections.emptySet();
        }
    }

    /** Checks one new message, then tells the listener, then raises the alerts. */
    private final class CheckTask implements Runnable {
        private final BlazorPackMessage message;
        private final long view;
        private final long alerts;

        CheckTask(BlazorPackMessage message, long view, long alerts) {
            this.message = message;
            this.view = view;
            this.alerts = alerts;
        }

        @Override
        public void run() {
            Set<String> matches = match(message);
            synchronized (BlazorMessageStore.this) {
                // Do not show a message that the store already removed.
                if (listener != null
                        && view == viewGeneration
                        && sizes.containsKey(message)) {
                    listener.messageAdded(message, matches);
                }
            }
            // Raise alerts without the lock. ZAP can wait for the UI thread here.
            if (!matches.isEmpty() && alerts == alertGeneration) {
                try {
                    alerter.accept(message, matches);
                } catch (RuntimeException e) {
                    LOGGER.warn("Failed to raise alerts", e);
                }
            }
        }
    }

    /** Checks saved messages for the display. It raises no alerts. */
    private final class LoadTask implements Runnable {
        private final List<BlazorPackMessage> loaded;
        private final long view;

        LoadTask(List<BlazorPackMessage> loaded, long view) {
            this.loaded = loaded;
            this.view = view;
        }

        @Override
        public void run() {
            List<Set<String>> matches = new ArrayList<>(loaded.size());
            for (BlazorPackMessage message : loaded) {
                matches.add(match(message));
            }
            synchronized (BlazorMessageStore.this) {
                if (listener != null && view == viewGeneration) {
                    listener.messagesReplaced(loaded, matches);
                }
            }
        }
    }
}
