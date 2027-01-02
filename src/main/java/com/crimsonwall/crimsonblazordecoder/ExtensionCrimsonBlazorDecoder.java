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

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import javax.swing.ImageIcon;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.Database;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import com.crimsonwall.crimsonblazordecoder.alert.BlazorAlertHelper;
import com.crimsonwall.crimsonblazordecoder.api.CrimsonBlazorDecoderAPI;
import com.crimsonwall.crimsonblazordecoder.db.TableBlazorMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackEncoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.DecoderUtils;
import com.crimsonwall.crimsonblazordecoder.export.MessageExporter;
import com.crimsonwall.crimsonblazordecoder.regex.RegexMatcher;
import com.crimsonwall.crimsonblazordecoder.store.BlazorMessageStore;
import com.crimsonwall.crimsonblazordecoder.regex.RegexConfig;
import com.crimsonwall.crimsonblazordecoder.regex.RegexStorage;
import com.crimsonwall.crimsonblazordecoder.scan.BlazorRegexPassiveScanRule;
import com.crimsonwall.crimsonblazordecoder.ui.CrimsonBlazorDecoderPanel;
import com.crimsonwall.crimsonblazordecoder.ui.DecodeBlazorPopupMenu;
import com.crimsonwall.crimsonblazordecoder.ui.DecodeSelectedPopupMenu;
import com.crimsonwall.crimsonblazordecoder.ui.OptionsRegexPanel;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.WebSocketObserver;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;
import org.zaproxy.zap.utils.DisplayUtils;

/**
 * Main extension class for the Crimson Blazor Decoder add-on.
 *
 * <p>This extension observes WebSocket messages, detects Blazor Pack messages (used by Blazor
 * Server applications), decodes them, and displays them in a dedicated UI panel with pretty-printed
 * JSON. Decoded messages are persisted to the ZAP session database, regex matches raise ZAP Alerts,
 * and the full decode stack is exposed via the ZAP API.
 */
public class ExtensionCrimsonBlazorDecoder extends ExtensionAdaptor {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonBlazorDecoder.class);

    public static final String NAME = "ExtensionCrimsonBlazorDecoder";

    /** The i18n prefix. */
    protected static final String PREFIX = "crimsonblazordecoder";

    /** Observer order - should receive messages after other processors. */
    private static final int OBSERVER_ORDER = 10000;

    /** Maximum payload size to process (10 MB). */
    private static final int MAX_PAYLOAD_SIZE = DecoderUtils.MAX_PAYLOAD_SIZE;

    private volatile ExtensionWebSocket extensionWebSocket;
    private volatile BlazorPackDecoder decoder;
    private volatile CrimsonBlazorDecoderPanel blazerPanel;
    private volatile CrimsonBlazorDecoderObserver webSocketObserver;
    /** Changes when the session changes or the add-on unloads. */
    private final java.util.concurrent.atomic.AtomicLong sessionGeneration =
            new java.util.concurrent.atomic.AtomicLong();

    private volatile RegexStorage regexStorage;
    private volatile RegexConfig regexConfig;
    private volatile OptionsRegexPanel optionsPanel;
    private volatile TableBlazorMessage tableBlazorMessage;
    private volatile BlazorAlertHelper alertHelper;
    private volatile BlazorRegexPassiveScanRule passiveScanRule;
    private volatile CrimsonBlazorDecoderAPI apiImplementor;
    private volatile BlazorMessageStore messageStore;

    /** The database that has our table listener. */
    private volatile Database database;

    /** The ID of the session that the store holds. */
    private long loadedSessionId;

    /** Shows if a session change was a save or an open. */
    private final SessionData sessionData = new SessionData();

    /**
     * Active WebSocket proxies keyed by channel ID. Used to send modified packets back to the
     * server on behalf of the client.
     */
    private final Map<Integer, WebSocketProxy> activeProxies = new ConcurrentHashMap<>();

    /** Creates the extension and sets the i18n prefix. */
    @SuppressWarnings("this-escape")
    public ExtensionCrimsonBlazorDecoder() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    /**
     * Registers the WebSocket observer, UI panel, options panel, database listener, API, popup
     * menus, and passive scan rule with ZAP.
     *
     * @param extensionHook the ZAP extension hook
     */
    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        this.decoder = new BlazorPackDecoder();
        this.webSocketObserver = new CrimsonBlazorDecoderObserver();
        this.regexStorage = new RegexStorage();
        this.alertHelper = new BlazorAlertHelper(this::findHandshake);
        this.messageStore =
                new BlazorMessageStore(
                        message -> RegexMatcher.findMatches(message, getRegexConfig()),
                        this::raiseAlerts);

        // Load regex config on startup
        getRegexConfig().load();

        // Register observer with WebSocket extension early
        registerWebSocketObserver();

        // Load the saved messages again when the session changes.
        extensionHook.addSessionListener(new SessionListener());

        if (hasView()) {
            extensionHook.getHookView().addStatusPanel(getBlazerPanel());
            messageStore.setListener(getBlazerPanel());
            // Register options panel in ZAP's Tools → Options dialog
            extensionHook.getHookView().addOptionPanel(getOptionsPanel());

            // Register popup menus for historical decode (feature 1.3)
            extensionHook.getHookMenu().addPopupMenuItem(
                    new DecodeSelectedPopupMenu(this));
            extensionHook.getHookMenu().addPopupMenuItem(
                    new DecodeBlazorPopupMenu(this));
        }

        // Register API (feature 3.4)
        try {
            this.apiImplementor = new CrimsonBlazorDecoderAPI(this);
            extensionHook.addApiImplementor(apiImplementor);
            LOGGER.info("Crimson Blazor Decoder API registered");
        } catch (Exception e) {
            LOGGER.warn("Failed to register API", e);
        }

        LOGGER.info("Crimson Blazor Decoder extension hooked successfully");
    }

    /**
     * Connects the message table to the database.
     *
     * <p>ZAP calls this method at startup before {@link #hook(ExtensionHook)}. ZAP calls it again
     * after it opens a new database. A database close removes all listeners, so add ours again.
     *
     * @param db the open database
     */
    @Override
    public void databaseOpen(Database db) {
        if (tableBlazorMessage == null) {
            tableBlazorMessage = new TableBlazorMessage();
        }
        // Remove first. The database keeps the listener when only the session file is saved.
        db.removeDatabaseListener(tableBlazorMessage);
        db.addDatabaseListener(tableBlazorMessage);
        database = db;
        try {
            tableBlazorMessage.databaseOpen(db.getDatabaseServer());
            // A snapshot closes the database and opens it again, with no call to this method.
            tableBlazorMessage.follow(db::getDatabaseServer);
        } catch (Exception e) {
            LOGGER.warn("Failed to connect the database table - persistence disabled", e);
            tableBlazorMessage.close();
        }
    }

    /** Loads the saved messages of the current session. ZAP has connected the table now. */
    @Override
    public void postInit() {
        synchronized (messageStore) {
            loadedSessionId = sessionId(Model.getSingleton().getSession());
            sessionData.remember(Model.getSingleton().getSession());
            hydrateMessages();
        }
    }

    /**
     * Indicates this extension supports dynamic unload.
     *
     * @return {@code true}
     */
    @Override
    public boolean canUnload() {
        return true;
    }

    /**
     * Cleans up observers, proxies, and UI resources when the extension is unloaded.
     */
    @Override
    public void unload() {
        super.unload();
        // Stop a bulk decode that runs now.
        nextSessionGeneration();
        if (blazerPanel != null) {
            blazerPanel.cleanup();
        }
        if (extensionWebSocket != null && webSocketObserver != null) {
            extensionWebSocket.removeAllChannelObserver(webSocketObserver);
            LOGGER.info("Crimson Blazor Decoder WebSocket observer removed");
        }
        if (messageStore != null) {
            messageStore.shutdown();
        }
        if (tableBlazorMessage != null) {
            // Remove the listener before the close, so the database does not open it again.
            if (database != null) {
                database.removeDatabaseListener(tableBlazorMessage);
            }
            tableBlazorMessage.close();
        }
        database = null;
        messageStore = null;
        if (alertHelper != null) {
            alertHelper.clearDedup();
        }
        activeProxies.clear();
        decoder = null;
        blazerPanel = null;
        webSocketObserver = null;
        extensionWebSocket = null;
        regexStorage = null;
        regexConfig = null;
        optionsPanel = null;
        tableBlazorMessage = null;
        alertHelper = null;
        passiveScanRule = null;
        apiImplementor = null;
    }

    /**
     * Returns the add-on author.
     *
     * @return the author string
     */
    @Override
    public String getAuthor() {
        return "Renico Koen / crimsonwall.com";
    }

    /**
     * Returns the localized add-on description.
     *
     * @return the description string
     */
    @Override
    public String getDescription() {
        return getMessages().getString(PREFIX + ".desc");
    }

    /**
     * Returns the add-on URL.
     *
     * @return the project URL, or null on error
     */
    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsonblazordecoder").toURL();
        } catch (Exception e) {
            return null;
        }
    }

    /** Register the WebSocket observer with the WebSocket extension. */
    private void registerWebSocketObserver() {
        ExtensionWebSocket ws =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionWebSocket.class);
        if (ws != null) {
            extensionWebSocket = ws;
            extensionWebSocket.addAllChannelObserver(webSocketObserver);
            LOGGER.info("Crimson Blazor Decoder WebSocket observer registered");
        } else {
            LOGGER.warn("WebSocket extension not found - Crimson Blazor Decoder will not function");
        }
    }

    /**
     * Replaces the messages in memory with the saved messages. It does not change the database and
     * raises no alerts.
     */
    public void hydrateMessages() {
        BlazorMessageStore store = messageStore;
        TableBlazorMessage table = tableBlazorMessage;
        if (store == null || table == null || !table.isConnected()) {
            return;
        }
        // The lock stops a new message from arriving between the read and the replace.
        synchronized (store) {
            List<BlazorPackMessage> persisted = table.getAllMessages();
            store.replaceAll(persisted);
            LOGGER.info("Loaded {} saved Blazor messages", persisted.size());
        }
    }

    private static long sessionId(Session session) {
        return session == null ? -1 : session.getSessionId();
    }

    /** Raises the alerts for one message. The store worker calls this method. */
    private void raiseAlerts(BlazorPackMessage message, Set<String> matches) {
        BlazorAlertHelper helper = alertHelper;
        if (helper != null) {
            helper.raiseAlertsIfNeeded(message, matches, getRegexConfig());
        }
    }

    /**
     * Finds the handshake of a channel. It uses the open connection first, then the data that the
     * websocket add-on saved.
     *
     * @return the handshake, or null
     */
    private HistoryReference findHandshake(int channelId) {
        WebSocketProxy proxy = activeProxies.get(channelId);
        if (proxy != null && proxy.getHandshakeReference() != null) {
            return proxy.getHandshakeReference();
        }
        ExtensionWebSocket ws = extensionWebSocket;
        if (ws == null) {
            return null;
        }
        try {
            WebSocketChannelDTO criteria = new WebSocketChannelDTO();
            criteria.setId(channelId);
            for (WebSocketChannelDTO channel : ws.getChannels(criteria)) {
                // The database gives 0 when the channel has no handshake.
                if (channel.getHistoryId() != null && channel.getHistoryId() > 0) {
                    return channel.getHandshakeReference();
                }
            }
        } catch (Exception e) {
            LOGGER.debug("Failed to read the handshake of channel {}", channelId, e);
        }
        return null;
    }

    /**
     * Returns the main UI panel, lazy-initialised.
     *
     * @return the Blazor Decoder panel
     */
    public CrimsonBlazorDecoderPanel getBlazerPanel() {
        if (blazerPanel == null) {
            blazerPanel = new CrimsonBlazorDecoderPanel(this);
        }
        return blazerPanel;
    }

    /**
     * Checks if a WebSocket channel is currently active (connected).
     *
     * @param channelId the channel ID to check
     * @return {@code true} if an active proxy exists for the channel
     */
    public boolean isChannelActive(int channelId) {
        return activeProxies.containsKey(channelId);
    }

    /**
     * Returns the Blazor Pack decoder instance.
     *
     * @return the decoder, or null after unload
     */
    public BlazorPackDecoder getDecoder() {
        return decoder;
    }

    /**
     * Returns the regex configuration, lazy-initialised with synchronized access.
     *
     * @return the regex configuration instance
     */
    public synchronized RegexConfig getRegexConfig() {
        if (regexConfig == null) {
            regexConfig = new RegexConfig();
        }
        return regexConfig;
    }

    /**
     * Returns the regex options panel, lazy-initialised with synchronized access.
     *
     * @return the options panel
     */
    public synchronized OptionsRegexPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new OptionsRegexPanel(this);
        }
        return optionsPanel;
    }

    /**
     * Returns the database table for persisted messages.
     *
     * @return the table, or null if persistence is disabled
     */
    public TableBlazorMessage getTableBlazorMessage() {
        return tableBlazorMessage;
    }

    /**
     * Returns the alert helper.
     *
     * @return the alert helper
     */
    public BlazorAlertHelper getAlertHelper() {
        return alertHelper;
    }

    /**
     * Saves a decoded message and adds it to the message store. The store then checks the regex
     * rules on its own thread.
     *
     * @param message the decoded message
     */
    public void addDecodedMessage(BlazorPackMessage message) {
        BlazorMessageStore store = messageStore;
        if (store == null) {
            return;
        }
        synchronized (store) {
            TableBlazorMessage table = tableBlazorMessage;
            // Persist to database (feature 1.1)
            if (table != null && table.isConnected()) {
                try {
                    table.insertMessage(message);
                } catch (Exception e) {
                    LOGGER.debug("Failed to persist message to database", e);
                }
            }
            store.add(message);
        }
    }

    /** Returns a number that changes when the session changes or the add-on unloads. */
    public long getSessionGeneration() {
        return sessionGeneration.get();
    }

    private void nextSessionGeneration() {
        BlazorMessageStore store = messageStore;
        if (store == null) {
            sessionGeneration.incrementAndGet();
            return;
        }
        // The lock puts the change before or after a complete add.
        synchronized (store) {
            sessionGeneration.incrementAndGet();
        }
    }

    /**
     * Adds a message only when the session did not change.
     *
     * @param message the decoded message
     * @param generation the value of {@link #getSessionGeneration()} at the start of the work
     * @return false when the session changed, so the message was not added
     */
    public boolean addDecodedMessage(BlazorPackMessage message, long generation) {
        BlazorMessageStore store = messageStore;
        if (store == null) {
            return false;
        }
        synchronized (store) {
            if (generation != sessionGeneration.get()) {
                return false;
            }
            addDecodedMessage(message);
            return true;
        }
    }

    /**
     * Clears all decoded messages from memory and the database.
     */
    public void clearDecodedMessages() {
        BlazorMessageStore store = messageStore;
        if (store == null) {
            return;
        }
        synchronized (store) {
            TableBlazorMessage table = tableBlazorMessage;
            if (table != null && table.isConnected()) {
                table.deleteAll();
            }
            store.clear();
        }
        if (alertHelper != null) {
            alertHelper.clearDedup();
        }
    }

    /** Returns the message store, or null before hook and after unload. */
    public BlazorMessageStore getMessageStore() {
        return messageStore;
    }

    /**
     * Returns a page of decoded messages (for API).
     *
     * @param offset the first position
     * @param count the maximum number of messages
     * @return list of BlazorPackMessage objects
     */
    public List<BlazorPackMessage> getPanelMessages(int offset, int count) {
        BlazorMessageStore store = messageStore;
        return store != null ? store.getPage(offset, count) : java.util.Collections.emptyList();
    }

    /**
     * Returns a specific message by its database ID (for API).
     *
     * @param dbId the database row ID
     * @return the message, or null if not found
     */
    public BlazorPackMessage getPanelMessageById(int dbId) {
        BlazorMessageStore store = messageStore;
        return store != null ? store.findByDbId(dbId) : null;
    }

    /**
     * Returns the total number of messages (for API).
     *
     * @return the message count
     */
    public int getPanelMessageCount() {
        BlazorMessageStore store = messageStore;
        return store != null ? store.size() : 0;
    }

    /**
     * Exports messages to a file (for API).
     *
     * <p>The "filtered" scope gives the rows that the UI filters show. Without a UI there are no
     * filters, so "filtered" gives the same messages as "all".
     *
     * @param format the export format ("json", "ndjson", "html")
     * @param scope the export scope ("all", "marked", "filtered")
     * @return the path to the exported file, or null when there are no messages
     * @throws IOException if the file cannot be written
     */
    public String exportMessages(String format, String scope) throws IOException {
        BlazorMessageStore store = messageStore;
        if (store == null) {
            return null;
        }
        List<BlazorPackMessage> toExport;
        CrimsonBlazorDecoderPanel panel = blazerPanel;
        if ("filtered".equalsIgnoreCase(scope) && panel != null) {
            toExport = panel.getVisibleMessages();
        } else {
            toExport = store.snapshot();
            if ("marked".equalsIgnoreCase(scope)) {
                toExport.removeIf(message -> !message.isMarked());
            }
        }
        return MessageExporter.export(toExport, format, getRegexConfig());
    }

    /**
     * Send a modified Blazor Pack packet to the server on the specified channel.
     *
     * <p>The {@code editedJson} is re-encoded as either a Blazor Pack binary packet or a text
     * SignalR message depending on {@code isBinary}. Only client-to-server (outgoing) traffic is
     * supported.
     *
     * @param channelId the WebSocket channel to send on
     * @param editedJson the JSON string representing the modified hub message
     * @param isBinary {@code true} to encode as a binary Blazor Pack packet; {@code false} for text
     * @throws IllegalArgumentException if {@code editedJson} cannot be parsed
     * @throws IOException if the underlying WebSocket send fails
     * @throws IllegalStateException if the channel is not currently active
     * @throws SendBlockedException if the ZAP mode or scope refuses the send
     */
    public void sendModifiedPacket(int channelId, String editedJson, boolean isBinary)
            throws IOException {
        WebSocketProxy proxy = activeProxies.get(channelId);
        if (proxy == null) {
            throw new IllegalStateException(
                    "No active WebSocket connection found for channel " + channelId);
        }
        // Check the ZAP mode and scope before the send.
        String blocked =
                sendBlockKey(
                        zapMode(),
                        channelUrl(proxy, channelId),
                        ExtensionCrimsonBlazorDecoder::isInScope);
        if (blocked != null) {
            throw new SendBlockedException(blocked);
        }

        BlazorPackEncoder encoder = new BlazorPackEncoder();
        byte[] payload;
        int opcode;

        if (isBinary) {
            Object hubMessage = encoder.parseJson(editedJson);
            payload = encoder.encodeAsBlazerPack(hubMessage);
            opcode = WebSocketMessage.OPCODE_BINARY;
        } else {
            payload = encoder.encodeAsTextMessage(editedJson);
            opcode = WebSocketMessage.OPCODE_TEXT;
        }

        WebSocketChannelDTO channelDto = new WebSocketChannelDTO();
        channelDto.setId(channelId);

        WebSocketMessageDTO dto = new WebSocketMessageDTO(channelDto);
        dto.setPayload(payload);
        dto.setOpcode(opcode);
        dto.setOutgoing(true);
        dto.setPayloadLength(payload.length);

        proxy.sendAndNotify(dto, WebSocketProxy.Initiator.MANUAL_REQUEST);
        LOGGER.info(
                "Sent modified Blazor Pack packet on channel {}: {} bytes, binary={}",
                channelId,
                payload.length,
                isBinary);
    }

    /** Tells the caller that the ZAP mode or scope refuses a send. */
    public static final class SendBlockedException extends IllegalStateException {

        private static final long serialVersionUID = 1L;

        SendBlockedException(String messageKey) {
            super(messageKey);
        }

        /** Returns the key of the message that gives the reason. */
        public String getMessageKey() {
            return getMessage();
        }
    }

    /**
     * Applies the send rule of the ZAP mode. This method has no side effects.
     *
     * @param mode the ZAP mode
     * @param channelUrl the URL of the channel, or null when it is unknown
     * @param inScope tells if an http or https URL is in scope
     * @return the message key of the refusal, or null when the send is permitted
     */
    static String sendBlockKey(Control.Mode mode, String channelUrl, Predicate<String> inScope) {
        if (mode == Control.Mode.safe) {
            return PREFIX + ".modify.send.blocked.safe";
        }
        if (mode == Control.Mode.protect) {
            // An unknown URL cannot be in scope.
            if (channelUrl == null || channelUrl.isBlank() || !inScope.test(httpForm(channelUrl))) {
                return PREFIX + ".modify.send.blocked.scope";
            }
        }
        return null;
    }

    // The ZAP scope uses http and https addresses. Change ws and wss to those forms.
    private static String httpForm(String url) {
        if (url.regionMatches(true, 0, "ws://", 0, 5)) {
            return "http://" + url.substring(5);
        }
        if (url.regionMatches(true, 0, "wss://", 0, 6)) {
            return "https://" + url.substring(6);
        }
        return url;
    }

    private static Control.Mode zapMode() {
        Control control = Control.getSingleton();
        return control == null ? Control.Mode.standard : control.getMode();
    }

    private static boolean isInScope(String url) {
        try {
            return Model.getSingleton().getSession().isInScope(url);
        } catch (RuntimeException e) {
            // Refuse the send when the scope cannot be read.
            LOGGER.debug("Cannot check the scope", e);
            return false;
        }
    }

    // Gets the URL from the channel data, then from the handshake. Returns null when unknown.
    private String channelUrl(WebSocketProxy proxy, int channelId) {
        try {
            WebSocketChannelDTO channel = proxy.getDTO();
            if (channel != null && channel.getUrl() != null && !channel.getUrl().isBlank()) {
                return channel.getUrl();
            }
            HistoryReference handshake = findHandshake(channelId);
            if (handshake != null && handshake.getURI() != null) {
                return handshake.getURI().toString();
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot read the URL of channel {}", channelId, e);
        }
        return null;
    }

    /** Cached icon to avoid repeated loading. */
    private static volatile ImageIcon cachedIcon;

    /**
     * Returns the add-on's icon, cached for reuse.
     *
     * @return the scaled icon
     */
    public static ImageIcon getIcon() {
        if (cachedIcon == null) {
            cachedIcon =
                    new ImageIcon(
                            DisplayUtils.getScaledIcon(
                                            ExtensionCrimsonBlazorDecoder.class.getResource(
                                                    "crimsonblazordecoder-icon.png"))
                                    .getImage());
        }
        return cachedIcon;
    }

    /**
     * Returns true when a frame looks like Blazor or SignalR traffic. The live listener and bulk
     * decode use the same check.
     *
     * @param payload frame bytes
     * @param isTextFrame true for a text frame
     * @return true when the frame must be decoded
     */
    public static boolean isBlazorFrame(byte[] payload, boolean isTextFrame) {
        if (payload == null || payload.length == 0) {
            return false;
        }
        String preview =
                new String(
                        payload,
                        0,
                        Math.min(200, payload.length),
                        java.nio.charset.StandardCharsets.UTF_8);
        return isPotentialBlazorMessage(preview, isTextFrame, payload);
    }

    /**
     * Quick heuristic to determine if a message might be a Blazor Pack message.
     *
     * @param payload The message payload as string preview
     * @param isTextFrame Whether this is a text frame
     * @param rawBytes The raw payload bytes
     * @return true if this might be a Blazor message
     */
    static boolean isPotentialBlazorMessage(
            String payload, boolean isTextFrame, byte[] rawBytes) {
        if (payload == null || payload.isEmpty()) {
            return false;
        }

        // For text frames, check for Blazor/SignalR-specific markers.
        // Generic JSON fields like "type" and "target" are excluded as they match
        // many non-Blazor protocols (e.g., JSON-RPC).
        if (isTextFrame) {
            return payload.contains("blazorpack")
                    || payload.contains("blazor")
                    || payload.contains("Blazor")
                    || payload.contains("renderBatch")
                    || payload.contains("RenderBatch")
                    || payload.contains("DispatchEvent")
                    || payload.contains("DotNet")
                    || payload.contains("Microsoft.AspNetCore")
                    || payload.contains("StartCircuit")
                    || payload.contains("EndInvokeJS")
                    || payload.contains("BeginInvokeDotNet")
                    || payload.contains("JS.")
                    || payload.contains("OnRenderCompleted")
                    || payload.contains("UpdateRootComponents")
                    || payload.contains("\"protocol\":")
                    || (payload.contains("\"type\":") && payload.contains("\"target\":"));
        }

        // For binary frames, accept frames that could be Blazor Pack messages.
        // Blazor Pack frames start with a VarInt length prefix followed by MessagePack data.
        // A valid single-byte VarInt (0x00-0x7f) gives the MessagePack payload length.
        // The next byte after the VarInt must be a valid MessagePack array start (fixarray 0x90-0x9f)
        // or a map start (0x80-0x8f), which is what SignalR hub messages use.
        if (rawBytes != null && rawBytes.length >= 3) {
            int firstByte = rawBytes[0] & 0xFF;
            if (firstByte <= 0x7f) {
                // Single-byte VarInt — verify frame is long enough and next byte is MessagePack
                if (firstByte > 0 && rawBytes.length >= firstByte + 1) {
                    // The MessagePack data starts directly after the one length byte.
                        int msgPackStart = rawBytes[1] & 0xFF;
                    // Check for fixarray (0x90-0x9f), array16 (0xdc), array32 (0xdd),
                    // fixmap (0x80-0x8f), map16 (0xde), map32 (0xdf)
                    if ((msgPackStart >= 0x90 && msgPackStart <= 0x9f)
                            || msgPackStart == 0xdc || msgPackStart == 0xdd
                            || (msgPackStart >= 0x80 && msgPackStart <= 0x8f)
                            || msgPackStart == 0xde || msgPackStart == 0xdf) {
                        return true;
                    }
                }
            } else {
                // Multi-byte VarInt (0x80-0xff) — accept only if the payload after VarInt
                // starts with a MessagePack structure indicator
                int varIntLen = 1;
                while (varIntLen < rawBytes.length && (rawBytes[varIntLen - 1] & 0x80) != 0) {
                    varIntLen++;
                }
                if (varIntLen < rawBytes.length) {
                    int msgPackStart = rawBytes[varIntLen] & 0xFF;
                    if ((msgPackStart >= 0x90 && msgPackStart <= 0x9f)
                            || msgPackStart == 0xdc || msgPackStart == 0xdd
                            || (msgPackStart >= 0x80 && msgPackStart <= 0x8f)
                            || msgPackStart == 0xde || msgPackStart == 0xdf) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** Keeps the message store the same as the session. */
    private class SessionListener implements SessionChangedListener {

        @Override
        public void sessionChanged(Session session) {
            BlazorMessageStore store = messageStore;
            if (store == null) {
                return;
            }
            synchronized (store) {
                long id = sessionId(session);
                // A save keeps the data. An open of a "Save as" copy or of its original can
                // keep the session ID.
                if (id != loadedSessionId || !sessionData.isSame(session)) {
                    loadedSessionId = id;
                    nextSessionGeneration();
                    store.discardPendingAlerts();
                    if (alertHelper != null) {
                        alertHelper.clearDedup();
                    }
                    // Remove the old messages from memory only. The database keeps its rows.
                    store.clear();
                }
                if (session != null) {
                    hydrateMessages();
                }
            }
        }

        @Override
        public void sessionAboutToChange(Session session) {
            // Stop a bulk decode before ZAP opens the other database.
            nextSessionGeneration();
            // ZAP can give null here. Read the session that is open now.
            sessionData.remember(Model.getSingleton().getSession());
        }

        @Override
        public void sessionScopeChanged(Session session) {}

        @Override
        public void sessionModeChanged(Control.Mode mode) {}
    }

    /**
     * WebSocket observer that intercepts and decodes Blazor Pack messages.
     *
     * <p>Registered with the ZAP WebSocket extension to receive all WebSocket message frames.
     * Filters for Blazor/SignalR messages, decodes them, and passes the result to the message store.
     */
    private class CrimsonBlazorDecoderObserver implements WebSocketObserver {

        @Override
        public int getObservingOrder() {
            return OBSERVER_ORDER;
        }

        @Override
        public boolean onMessageFrame(int channelId, WebSocketMessage message) {
            if (!message.isFinished()) {
                // Only process complete messages
                return true;
            }

            int opcode = message.getOpcode();
            if (opcode != WebSocketMessage.OPCODE_TEXT
                    && opcode != WebSocketMessage.OPCODE_BINARY) {
                // Only process text and binary frames
                return true;
            }

            try {
                byte[] payloadBytes = message.getPayload();

                if (payloadBytes == null || payloadBytes.length == 0) {
                    return true;
                }

                if (payloadBytes.length > MAX_PAYLOAD_SIZE) {
                    LOGGER.debug("Payload too large to process: {} bytes", payloadBytes.length);
                    return true;
                }

                boolean isTextFrame = opcode == WebSocketMessage.OPCODE_TEXT;
                if (!isBlazorFrame(payloadBytes, isTextFrame)) {
                    return true;
                }

                // Try to decode
                BlazorPackDecoder localDecoder = decoder;
                if (localDecoder == null) {
                    return true;
                }
                BlazorPackMessage blazorMessage = localDecoder.decode(payloadBytes, isTextFrame);
                if (blazorMessage != null) {
                    blazorMessage.setMessageId(channelId);
                    blazorMessage.setBinary(!isTextFrame);
                    blazorMessage.setOutgoing(
                            message.getDirection() == WebSocketMessage.Direction.OUTGOING);
                    // Keep the frame time. Bulk decode uses it to find stored frames.
                    if (message.getTimestamp() != null) {
                        blazorMessage.setTimestamp(message.getTimestamp().getTime());
                    }
                    LOGGER.info(
                            "Decoded Blazor message: type={}, channel={}",
                            blazorMessage.getMessageType(),
                            channelId);
                    addDecodedMessage(blazorMessage);
                } else {
                    LOGGER.debug("Failed to decode message as Blazor Pack");
                }

            } catch (Exception | StackOverflowError e) {
                // An error here must not end the thread that forwards the channel.
                LOGGER.error("Error processing WebSocket message for Blazor Pack", e);
            }

            return true;
        }

        @Override
        public void onStateChange(
                org.zaproxy.zap.extension.websocket.WebSocketProxy.State state,
                org.zaproxy.zap.extension.websocket.WebSocketProxy proxy) {
            LOGGER.debug("WebSocket state changed: {}, channel: {}", state, proxy.getChannelId());
            if (state == WebSocketProxy.State.OPEN) {
                activeProxies.put(proxy.getChannelId(), proxy);
            } else if (state == WebSocketProxy.State.CLOSED
                    || state == WebSocketProxy.State.CLOSING) {
                activeProxies.remove(proxy.getChannelId());
            }
        }
    }

}
