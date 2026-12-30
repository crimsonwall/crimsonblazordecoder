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
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessageType;
import com.crimsonwall.crimsonblazordecoder.regex.RegexEntry;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.apache.commons.httpclient.URI;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.Database;
import org.parosproxy.paros.db.DatabaseListener;
import org.parosproxy.paros.db.paros.ParosDatabaseServer;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.zaproxy.zap.extension.websocket.WebSocketObserver;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;

/**
 * Runs the extension in the same order as ZAP, without a UI.
 *
 * <p>The database is a real HSQLDB database in memory. The other ZAP parts are mocks.
 */
public class ZapHarness {

    public static final String RULE = "crimson-rule";
    public static final String HANDSHAKE_URI = "https://crimsonwall.com/_blazor?id=CW-1";
    public static final int CHANNEL = 7;

    public final Database db = mock(Database.class);
    public final List<DatabaseListener> listeners = new ArrayList<>();
    public final ExtensionAlert alerts = mock(ExtensionAlert.class);
    public final ExtensionWebSocket webSocket = mock(ExtensionWebSocket.class);
    public final Session session = mock(Session.class);
    public ExtensionCrimsonBlazorDecoder extension;
    public ExtensionHook hook;

    public final Model model = mock(Model.class);
    private String dbName = newDbName();

    public ZapHarness() throws Exception {
        Constant.setZapHome(System.getProperty("crimson.test.zapHome"));

        ParosDatabaseServer server = mock(ParosDatabaseServer.class);
        when(server.getNewConnection()).thenAnswer(i -> connect(dbName));
        when(db.getDatabaseServer()).thenReturn(server);
        doAnswer(i -> listeners.add(i.getArgument(0))).when(db).addDatabaseListener(any());
        doAnswer(i -> listeners.remove(i.<DatabaseListener>getArgument(0)))
                .when(db)
                .removeDatabaseListener(any());

        ExtensionLoader loader = mock(ExtensionLoader.class);
        when(loader.getExtension(ExtensionAlert.class)).thenReturn(alerts);
        when(loader.getExtension(ExtensionWebSocket.class)).thenReturn(webSocket);
        when(model.getDb()).thenReturn(db);
        when(model.getSession()).thenReturn(session);
        when(session.getSessionId()).thenReturn(1L);
        Model.setSingletonForTesting(model);
        Control.initSingletonForTesting(model, loader);
    }

    public static String newDbName() {
        return "crimson-" + UUID.randomUUID();
    }

    private static Connection connect(String name) throws Exception {
        return DriverManager.getConnection("jdbc:hsqldb:mem:" + name, "SA", "");
    }

    /** Starts a new extension instance, as ZAP does at startup. */
    public ExtensionCrimsonBlazorDecoder start() throws Exception {
        extension = new ExtensionCrimsonBlazorDecoder();
        extension.init();
        extension.databaseOpen(db);
        hook = new ExtensionHook(model, null);
        extension.hook(hook);
        extension.getRegexConfig()
                .setEntries(
                        List.of(new RegexEntry(RULE, "CW-SECRET-[0-9]+", true, true, true, 3, 3)));
        extension.postInit();
        return extension;
    }

    /** Does the same steps as ZAP when it closes one database and opens another. */
    public void changeSession(String newDbName, long sessionId) throws Exception {
        for (SessionChangedListener l : hook.getSessionListenerList()) {
            l.sessionAboutToChange(null);
        }
        listeners.clear();
        dbName = newDbName;
        when(session.getSessionId()).thenReturn(sessionId);
        extension.databaseOpen(db);
        for (SessionChangedListener l : hook.getSessionListenerList()) {
            l.sessionChanged(session);
        }
    }

    public String dbName() {
        return dbName;
    }

    /** Returns the number of saved message rows. Returns 0 when the table does not exist. */
    public int rows() throws Exception {
        try (Connection c = connect(dbName);
                Statement s = c.createStatement()) {
            try (ResultSet r = s.executeQuery("SELECT COUNT(*) FROM crimsonblazor_messages")) {
                r.next();
                return r.getInt(1);
            } catch (java.sql.SQLSyntaxErrorException e) {
                return 0;
            }
        }
    }

    public static HistoryReference handshake() throws Exception {
        HistoryReference ref = mock(HistoryReference.class);
        HttpMessage message = new HttpMessage(new URI(HANDSHAKE_URI, true));
        when(ref.getHttpMessage()).thenReturn(message);
        return ref;
    }

    public WebSocketObserver observer() {
        ArgumentCaptor<WebSocketObserver> captor = ArgumentCaptor.forClass(WebSocketObserver.class);
        Mockito.verify(webSocket, Mockito.atLeastOnce()).addAllChannelObserver(captor.capture());
        return captor.getValue();
    }

    /** Tells the extension that a channel is open. */
    public HistoryReference openChannel(int channelId) throws Exception {
        HistoryReference ref = handshake();
        WebSocketProxy proxy = mock(WebSocketProxy.class);
        when(proxy.getChannelId()).thenReturn(channelId);
        when(proxy.getHandshakeReference()).thenReturn(ref);
        observer().onStateChange(WebSocketProxy.State.OPEN, proxy);
        return ref;
    }

    public static BlazorPackMessage message(String value) {
        BlazorPackMessage message = new BlazorPackMessage();
        message.setMessageType(BlazorPackMessageType.JS_INTEROP);
        message.setMessageId(CHANNEL);
        message.setMethod("crimson-method");
        message.addDecodedField("value", value);
        return message;
    }

    /** Waits for work that another thread does. */
    public static void await(BooleanSupplier condition) throws InterruptedException {
        long end = System.currentTimeMillis() + 5000;
        while (!condition.getAsBoolean() && System.currentTimeMillis() < end) {
            Thread.sleep(20);
        }
    }
}
