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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.crimsonwall.crimsonblazordecoder.db.TableBlazorMessage;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.db.paros.ParosDatabase;
import org.parosproxy.paros.extension.option.DatabaseParam;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * Does to the table what ZAP 2.17.1 does at a session change. A close removes all database
 * listeners. ZAP calls databaseOpen of the extension at an open and at a save, but not at a
 * snapshot.
 */
class TableBlazorMessageSessionTest {

    /** Connects the table in the same way as databaseOpen of the extension does. */
    private static void connect(ParosDatabase db, TableBlazorMessage table) throws Exception {
        db.removeDatabaseListener(table);
        db.addDatabaseListener(table);
        table.databaseOpen(db.getDatabaseServer());
        table.follow(db::getDatabaseServer);
    }

    @Test
    void aSavedSessionOpensAgain(@TempDir Path dir) throws Exception {
        ParosDatabase db = newSession(dir);
        TableBlazorMessage table = new TableBlazorMessage();
        connect(db, table);
        write(table, 1);
        db.close(false, false);
        db.open(name(dir, "crimson-first"));
        connect(db, table);
        assertEquals(1, count(table));
        db.close(false, false);
    }

    @Test
    void rowsAreSavedAfterSaveAs(@TempDir Path dir) throws Exception {
        ParosDatabase db = newSession(dir);
        TableBlazorMessage table = new TableBlazorMessage();
        connect(db, table);
        db.close(false, false);
        copy(dir, "crimson-first", "crimson-second");
        db.open(name(dir, "crimson-second"));
        connect(db, table);
        write(table, 1);
        assertEquals(1, count(table));
        db.close(false, false);
    }

    @Test
    void rowsAreSavedAfterASnapshot(@TempDir Path dir) throws Exception {
        ParosDatabase db = newSession(dir);
        TableBlazorMessage table = new TableBlazorMessage();
        connect(db, table);
        write(table, 1);
        db.close(false, false);
        copy(dir, "crimson-first", "crimson-snapshot");
        db.open(name(dir, "crimson-first"));
        write(table, 2);
        assertEquals(2, count(table));
        db.close(false, false);
    }

    private static void write(TableBlazorMessage table, int number) throws Exception {
        table.insertMessage(ZapHarness.message("CW-value-" + number));
    }

    private static int count(TableBlazorMessage table) throws Exception {
        return table.getAllMessages().size();
    }

    private static String name(Path dir, String session) {
        return dir.resolve(session + ".session").toString();
    }

    /** Opens a new session database, as ZAP does: from its empty database script. */
    private static ParosDatabase newSession(Path dir) throws Exception {
        Constant.setZapHome(dir.resolve("home").toString());
        DatabaseParam options = new DatabaseParam();
        options.load(new ZapXmlConfiguration());
        ParosDatabase db = new ParosDatabase();
        db.setDatabaseOptions(options);
        try (InputStream script =
                Constant.class.getResourceAsStream("/org/zaproxy/zap/resources/zapdb.script")) {
            Files.copy(script, dir.resolve("crimson-first.session.script"));
        }
        db.open(name(dir, "crimson-first"));
        return db;
    }

    /** Copies the database files to a new name, as ZAP does at Save as and Snapshot. */
    private static void copy(Path dir, String from, String to) throws Exception {
        try (Stream<Path> files = Files.list(dir)) {
            for (Path file : files.toList()) {
                String name = file.getFileName().toString();
                if (name.startsWith(from + ".session")) {
                    Files.copy(file, dir.resolve(name.replace(from, to)));
                }
            }
        }
    }
}
