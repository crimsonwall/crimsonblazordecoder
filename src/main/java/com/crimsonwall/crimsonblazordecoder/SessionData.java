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

import java.util.ArrayList;
import java.util.List;
import org.parosproxy.paros.model.Session;

/**
 * Tells a save from the open of another session. A "Save as" copy keeps the session ID. Thus the
 * ID is not enough when the user opens the original again. ZAP builds a new Sites tree and new
 * contexts each time it opens a session. A save or a snapshot keeps them.
 */
final class SessionData {

    private List<Object> seen = List.of();

    /** Call this before each session change, and one time at the start. */
    synchronized void remember(Session session) {
        seen = objects(session);
    }

    /** True when ZAP holds the same data as at the last {@link #remember}. */
    synchronized boolean isSame(Session session) {
        List<Object> now = objects(session);
        if (seen.isEmpty() || now.size() != seen.size() || !now.get(0).equals(seen.get(0))) {
            return false;
        }
        for (int i = 1; i < now.size(); i++) {
            if (now.get(i) != seen.get(i)) {
                return false;
            }
        }
        return true;
    }

    /** The ID first, then the objects that ZAP replaces at an open. */
    private static List<Object> objects(Session session) {
        if (session == null) {
            return List.of();
        }
        List<Object> out = new ArrayList<>();
        out.add(session.getSessionId());
        out.add(session);
        out.add(session.getSiteTree());
        if (session.getContexts() != null) {
            out.addAll(session.getContexts());
        }
        return out;
    }
}
