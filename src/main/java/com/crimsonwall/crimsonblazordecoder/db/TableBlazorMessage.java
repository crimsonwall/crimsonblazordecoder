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
package com.crimsonwall.crimsonblazordecoder.db;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.DatabaseServer;
import org.parosproxy.paros.db.DatabaseUnsupportedException;
import org.parosproxy.paros.db.DbUtils;
import org.parosproxy.paros.db.paros.ParosAbstractTable;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessageType;
import com.crimsonwall.crimsonblazordecoder.decoder.DecoderUtils;

/**
 * Database table for persisting decoded Blazor Pack messages in the ZAP session database.
 *
 * <p>Extends {@link ParosAbstractTable} to integrate with ZAP's session lifecycle. Messages are
 * GZIP-compressed for storage with a configurable retention cap.
 */
public class TableBlazorMessage extends ParosAbstractTable {

    private static final Logger LOGGER = LogManager.getLogger(TableBlazorMessage.class);

    // Use upper case. DbUtils.hasTable compares the case, and HSQLDB saves names in upper case.
    private static final String TABLE_NAME = "CRIMSONBLAZOR_MESSAGES";
    private static final int SCHEMA_VERSION = 1;

    /** Maximum number of messages to persist before auto-purging oldest. */
    private static final int DEFAULT_MAX_MESSAGES = 10000;

    /** Maximum decoded JSON size to persist (500 KB). */
    private static final int MAX_DECODED_JSON_SIZE = 512_000;

    /** Maximum raw bytes size to persist (10 MB). */
    private static final int MAX_RAW_BYTES_SIZE = DecoderUtils.MAX_PAYLOAD_SIZE;

    private PreparedStatement psInsert;
    private PreparedStatement psUpdateMark;
    private PreparedStatement psUpdateNotes;
    private PreparedStatement psDeleteAll;
    private PreparedStatement psCount;

    /** Gives the database server that ZAP uses now. It is null until {@link #follow}. */
    private Supplier<DatabaseServer> current;

    /** The database server that the table was connected to, or tried to connect to. */
    private DatabaseServer connected;

    /**
     * Makes the table connect again when ZAP has a new database server. ZAP removes all database
     * listeners when it closes a database. After a snapshot it tells no extension.
     */
    public synchronized void follow(Supplier<DatabaseServer> server) {
        current = server;
    }

    @Override
    public synchronized void databaseOpen(DatabaseServer server)
            throws DatabaseException, DatabaseUnsupportedException {
        // One try for each server. A failure must not repeat at each message.
        connected = server;
        super.databaseOpen(server);
    }

    /** Connects to the present database when it is not the one of the statements. */
    private void reconnectWhenReplaced() {
        DatabaseServer now = current == null ? null : current.get();
        if (now == null || now == connected) {
            return;
        }
        try {
            databaseOpen(now);
        } catch (DatabaseException | DatabaseUnsupportedException e) {
            LOGGER.warn("Cannot connect the Blazor table to the new database", e);
        }
    }

    @Override
    protected synchronized void reconnect(Connection conn) throws DatabaseException {
        try {
            createTableIfNotExists(conn);
            prepareStatements(conn);
            LOGGER.info("Crimson Blazor Decoder database table connected");
        } catch (SQLException e) {
            throw new DatabaseException(e);
        }
    }

    private void createTableIfNotExists(Connection conn) throws SQLException {
        if (DbUtils.hasTable(conn, TABLE_NAME)) {
            return;
        }

        // HSQLDB needs DEFAULT before NOT NULL.
        try (Statement stmt = conn.createStatement()) {
            stmt.execute(
                    "CREATE CACHED TABLE " + TABLE_NAME + " ("
                            + "id IDENTITY PRIMARY KEY, "
                            + "schema_version INTEGER DEFAULT " + SCHEMA_VERSION + " NOT NULL, "
                            + "channel_id INTEGER NOT NULL, "
                            + "timestamp BIGINT NOT NULL, "
                            + "type VARCHAR(32) NOT NULL, "
                            + "outgoing BOOLEAN DEFAULT FALSE NOT NULL, "
                            + "is_binary BOOLEAN DEFAULT FALSE NOT NULL, "
                            + "decoded_json CLOB, "
                            + "raw_bytes BLOB, "
                            + "raw_payload CLOB, "
                            + "marked BOOLEAN DEFAULT FALSE NOT NULL, "
                            + "notes CLOB, "
                            + "invocation_id VARCHAR(128), "
                            + "method VARCHAR(512), "
                            + "summary VARCHAR(512)"
                            + ")");
        }

        // Create indexes
        String[] indexes = {
            "CREATE INDEX idx_blazor_channel ON " + TABLE_NAME + " (channel_id)",
            "CREATE INDEX idx_blazor_type ON " + TABLE_NAME + " (type)",
            "CREATE INDEX idx_blazor_timestamp ON " + TABLE_NAME + " (timestamp)",
            "CREATE INDEX idx_blazor_invocation ON " + TABLE_NAME + " (invocation_id)"
        };
        for (String idx : indexes) {
            try (Statement stmt = conn.createStatement()) {
                stmt.execute(idx);
            } catch (SQLException e) {
                // Index may already exist
            }
        }
    }

    /** The number of saved rows, or -1 when not known. */
    private int rowCount = -1;

    private void prepareStatements(Connection conn) throws SQLException {
        psInsert = conn.prepareStatement(
                "INSERT INTO " + TABLE_NAME
                        + " (schema_version, channel_id, timestamp, type, outgoing, "
                        + "is_binary, decoded_json, raw_bytes, raw_payload, marked, notes, "
                        + "invocation_id, method, summary) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                Statement.RETURN_GENERATED_KEYS);

        psUpdateMark = conn.prepareStatement(
                "UPDATE " + TABLE_NAME + " SET marked = ? WHERE id = ?");

        psUpdateNotes = conn.prepareStatement(
                "UPDATE " + TABLE_NAME + " SET notes = ? WHERE id = ?");

        psDeleteAll = conn.prepareStatement("DELETE FROM " + TABLE_NAME);

        psCount = conn.prepareStatement("SELECT COUNT(*) FROM " + TABLE_NAME);
        rowCount = -1;
    }

    /**
     * Inserts a decoded Blazor Pack message into the database.
     *
     * <p>Synchronized because {@link PreparedStatement} is not thread-safe and this method is called
     * from the WebSocket observer thread.
     *
     * @param message the decoded message to persist
     * @return the generated database row ID, or -1 on failure
     */
    public synchronized int insertMessage(BlazorPackMessage message) {
        reconnectWhenReplaced();
        try {
            int col = 1;
            psInsert.setInt(col++, SCHEMA_VERSION);
            psInsert.setInt(col++, message.getMessageId());
            psInsert.setLong(col++, message.getTimestamp());
            psInsert.setString(col++, message.getMessageType() != null
                    ? message.getMessageType().name() : "UNKNOWN");
            psInsert.setBoolean(col++, message.isOutgoing());
            psInsert.setBoolean(col++, message.isBinary());

            String decodedJson = message.toPrettyJson();
            if (decodedJson != null && decodedJson.length() > MAX_DECODED_JSON_SIZE) {
                decodedJson = decodedJson.substring(0, MAX_DECODED_JSON_SIZE) + "... (truncated)";
            }
            psInsert.setString(col++, decodedJson);

            byte[] rawBytes = message.getRawBytes();
            if (rawBytes != null && rawBytes.length > 0 && rawBytes.length <= MAX_RAW_BYTES_SIZE) {
                psInsert.setBytes(col++, compress(rawBytes));
            } else {
                psInsert.setNull(col++, java.sql.Types.BLOB);
            }

            String rawPayload = message.getRawPayload();
            if (rawPayload != null && rawPayload.length() > MAX_DECODED_JSON_SIZE) {
                rawPayload = rawPayload.substring(0, MAX_DECODED_JSON_SIZE);
            }
            psInsert.setString(col++, rawPayload);

            psInsert.setBoolean(col++, message.isMarked());
            psInsert.setString(col++, message.getNotes());
            // Values from traffic can be longer than the columns.
            psInsert.setString(col++, cut(message.getInvocationId(), 128));
            psInsert.setString(col++, cut(message.getMethod(), 512));

            String summary = extractSummary(message);
            psInsert.setString(col, summary != null && summary.length() > 512
                    ? summary.substring(0, 512) : summary);

            psInsert.executeUpdate();

            try (ResultSet rs = psInsert.getGeneratedKeys()) {
                if (rs.next()) {
                    int id = rs.getInt(1);
                    message.setDbId(id);
                    if (rowCount >= 0) {
                        rowCount++;
                    }
                    purgeIfNeeded(DEFAULT_MAX_MESSAGES);
                    return id;
                }
            }
            return -1;
        } catch (SQLException e) {
            LOGGER.error("Failed to insert Blazor message into database", e);
            return -1;
        }
    }

    /**
     * Reads all persisted messages from the database.
     *
     * @return list of reconstructed BlazorPackMessage objects
     */
    public synchronized List<BlazorPackMessage> getAllMessages() {
        List<BlazorPackMessage> messages = new ArrayList<>();
        reconnectWhenReplaced();
        try {
            Connection conn = getConnection();
            if (conn == null) return messages;

            try (Statement stmt = conn.createStatement();
                    ResultSet rs = stmt.executeQuery(
                            "SELECT * FROM " + TABLE_NAME + " ORDER BY timestamp ASC, id ASC")) {
                while (rs.next()) {
                    BlazorPackMessage msg = resultSetToMessage(rs);
                    if (msg != null) messages.add(msg);
                }
            }
        } catch (SQLException | DatabaseException e) {
            LOGGER.error("Failed to read Blazor messages from database", e);
        }
        return messages;
    }

    /**
     * Returns the total number of persisted messages.
     */
    public synchronized int getMessageCount() {
        reconnectWhenReplaced();
        try {
            try (ResultSet rs = psCount.executeQuery()) {
                if (rs.next()) return rs.getInt(1);
            }
        } catch (SQLException e) {
            LOGGER.error("Failed to count Blazor messages", e);
        }
        return 0;
    }

    /**
     * Updates the marked status of a persisted message.
     */
    public synchronized void updateMark(int id, boolean marked) {
        reconnectWhenReplaced();
        try {
            psUpdateMark.setBoolean(1, marked);
            psUpdateMark.setInt(2, id);
            psUpdateMark.executeUpdate();
        } catch (SQLException e) {
            LOGGER.error("Failed to update mark for message {}", id, e);
        }
    }

    /**
     * Updates the notes for a persisted message.
     */
    public synchronized void updateNotes(int id, String notes) {
        reconnectWhenReplaced();
        try {
            psUpdateNotes.setString(1, notes);
            psUpdateNotes.setInt(2, id);
            psUpdateNotes.executeUpdate();
        } catch (SQLException e) {
            LOGGER.error("Failed to update notes for message {}", id, e);
        }
    }

    /** Deletes all persisted messages. */
    public synchronized void deleteAll() {
        reconnectWhenReplaced();
        try {
            psDeleteAll.executeUpdate();
            rowCount = 0;
        } catch (SQLException e) {
            LOGGER.error("Failed to delete all Blazor messages", e);
        }
    }

    /** Purges oldest messages if over the limit. */
    public synchronized void purgeIfNeeded(int maxMessages) {
        try {
            // Count in memory. A count query for each insert slows the traffic.
            if (rowCount < 0) {
                rowCount = getMessageCount();
            }
            int count = rowCount;
            if (count > maxMessages) {
                int excess = count - maxMessages + (maxMessages / 10);
                Connection conn = getConnection();
                if (conn == null) return;
                try (PreparedStatement stmt = conn.prepareStatement(
                        "DELETE FROM " + TABLE_NAME
                                + " WHERE id IN (SELECT id FROM "
                                + TABLE_NAME + " ORDER BY timestamp ASC LIMIT ?)")) {
                    stmt.setInt(1, excess);
                    int deleted = stmt.executeUpdate();
                    rowCount -= deleted;
                    LOGGER.info("Purged {} oldest Blazor messages (limit: {})", deleted, maxMessages);
                }
            }
        } catch (SQLException | DatabaseException e) {
            LOGGER.error("Failed to purge old Blazor messages", e);
        }
    }

    private BlazorPackMessage resultSetToMessage(ResultSet rs) throws SQLException {
        BlazorPackMessage msg = new BlazorPackMessage();
        msg.setDbId(rs.getInt("id"));
        msg.setMessageId(rs.getInt("channel_id"));
        msg.setTimestamp(rs.getLong("timestamp"));

        String typeName = rs.getString("type");
        try {
            msg.setMessageType(BlazorPackMessageType.valueOf(typeName));
        } catch (IllegalArgumentException e) {
            msg.setMessageType(BlazorPackMessageType.UNKNOWN);
        }

        msg.setOutgoing(rs.getBoolean("outgoing"));
        msg.setBinary(rs.getBoolean("is_binary"));
        msg.setRawPayload(rs.getString("raw_payload"));
        msg.setMarked(rs.getBoolean("marked"));
        msg.setNotes(rs.getString("notes"));
        msg.setInvocationId(rs.getString("invocation_id"));
        msg.setMethod(rs.getString("method"));

        byte[] compressedBytes = rs.getBytes("raw_bytes");
        if (compressedBytes != null) {
            try {
                msg.setRawBytes(decompress(compressedBytes));
            } catch (IOException e) {
                LOGGER.debug("Failed to decompress raw bytes for message {}", msg.getDbId());
            }
        }

        String decodedJson = rs.getString("decoded_json");
        if (decodedJson != null && !decodedJson.isEmpty()) {
            msg.setPersistedJson(decodedJson);
        }
        return msg;
    }

    private static String cut(String value, int length) {
        return value == null || value.length() <= length ? value : value.substring(0, length);
    }

    private static String extractSummary(BlazorPackMessage message) {
        if (message.getMethod() != null) return "Method: " + message.getMethod();
        if (message.getDecodedData().containsKey("method")) return "Method: " + message.getDecodedData().get("method");
        switch (message.getMessageType()) {
            case PROTOCOL_HANDSHAKE: return "Handshake";
            case RENDER_BATCH: return "Render Batch";
            case CIRCUIT_START: return "Start Circuit";
            case CIRCUIT_CLOSE: return "Circuit Close";
            case JS_INTEROP: return "JS Interop";
            case ERROR: return "Error";
            default: break;
        }
        if (message.getRawPayload() != null) {
            String payload = message.getRawPayload();
            return payload.length() > 50 ? payload.substring(0, 50) + "..." : payload;
        }
        return "Unknown";
    }

    private static byte[] compress(byte[] data) {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gzip = new java.util.zip.GZIPOutputStream(bos)) {
            gzip.write(data);
        } catch (IOException e) {
            return data;
        }
        return bos.toByteArray();
    }

    private static byte[] decompress(byte[] compressed) throws IOException {
        ByteArrayInputStream bis = new ByteArrayInputStream(compressed);
        try (java.util.zip.GZIPInputStream gzip = new java.util.zip.GZIPInputStream(bis)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = gzip.read(buffer)) != -1) {
                bos.write(buffer, 0, n);
            }
            return bos.toByteArray();
        }
    }

    /** Returns true after the table connects to a database and before {@link #close()}. */
    public synchronized boolean isConnected() {
        reconnectWhenReplaced();
        return psInsert != null;
    }

    /** Release prepared statements and connection reference. */
    public synchronized void close() {
        // ParosAbstractTable manages the connection; just null out our statements
        current = null;
        psInsert = null;
        psUpdateMark = null;
        psUpdateNotes = null;
        psDeleteAll = null;
        psCount = null;
    }
}
