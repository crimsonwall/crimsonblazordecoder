# Changelog

All notable changes to this add-on will be documented in this file.

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.

### Fixed

- Messages that arrive after "Snapshot session" are saved.
- Alert memory of a "Save as" copy does not stay when you open the original again.
- "Send to Server" obeys the ZAP mode. Safe mode refuses the send.
- Protected mode refuses a send to a URL that is unknown or not in scope. The Modify tab shows the reason.

## [2.0.2] - 2026-12-31

### Fixed

- "Decode as Blazor Pack" and "Decode All Blazor Frames" work. Both failed with a `NullPointerException` before.
- "Decode as Blazor Pack" decodes the selected message, not the newest one. Select exactly one row.
- "Decode All Blazor Frames" reads each frame with its full payload.
- An invocation that has an invocation ID shows the correct method name. StartCircuit is typed correctly.
- Pings no longer hide later messages of a frame. Skipped messages are marked and logged.
- Brackets in a string no longer stop the parse of a text record. The rules read rejected records.
- Cut depth, arrays and maps show a truncation marker. A cut message cannot be sent.
- One frame has limits for decoded values, JSON text, rule input, rule reads and rule time.
- A message shows `crimsonNotChecked` when the rules cannot read all of its data.
- A rule that cannot check all of a message shows `Not checked completely: <rule>`.
- Nested brackets in a string can no longer make a very large JSON text.
- Values below the depth limit give one marker and one log line.
- A record that looks like a Ping keeps its data. Extra fields and elements reach the rules.
- A second field with the same name, or text after a record, no longer hides data.
- The rules skip `arg_4_0`, `arg_4_1`, `rawPayload` and `messagePackData` only for numbers and hex.
- A text frame that starts with the bytes of a binary Ping is read as text.
- "Decode All" tells you how many old frames it did not add.
- Clear keeps the queued checks of large messages in a smaller form.
- A table change keeps your text in the Modify and Notes tabs.
- The table removes all old rows after a session load.
- Queued regex checks of removed messages have a memory limit.
- A JSON Ping is no longer the main message of a batch.
- Each message of a batch has its own 5,000 character regex limit, within the frame limit.
- "Decode All" stops when the session changes. It does not add removed frames again.
- Deleted regex rules stay deleted. A damaged rules file gets a `.bak` copy before a save.

## [2.0.1] - 2026-12-30

### Fixed
- The live listener no longer drops most binary frames under 128 bytes.
- Deeply nested JSON no longer stops the WebSocket thread.
- Regex rules check every message of a batched frame.
- Render batch strings longer than 127 characters are read completely.
- A long token no longer makes regex rules skip. A skipped rule is logged.
- The message list has a 200 MB limit. The decoder no longer keeps `messagePackData`.
- Large values show a truncation marker. A cut message cannot be sent.
- Modify and resend keeps unsigned integers, whole floats, extensions and tag-like keys. The
  editor no longer shows `$json` wrappers.
- The message table does not render traffic as HTML. The Modify tab keeps your text.
- "Decode All" runs in the background, uses the live filter and skips stored messages.
- The diff is skipped above 3000 lines. Long method names no longer stop persistence.
- A rules file that cannot be read is kept. Export files are private to the owner.
- ZAP now accepts regex alerts. Each alert uses the WebSocket handshake message and its URI. ZAP gets no alert when there is no handshake.
- The extension now saves messages to the session database and loads them at startup and after a session change. The table was never created before.
- Loaded messages show their saved JSON. Loading raises no alerts.
- The API, regex alerts and export now work in daemon mode. Regex checks run on a background thread.
- In daemon mode, the export scope "filtered" gives all messages, because there are no filters.
- Unload now removes the database listener.
- Marks and notes on the first saved message are now stored.
- You can set the websocket add-on file for the build with `-PwebsocketAddonJar=<path>`.

## 2.0.0 - 2026-05-30

### Added
- **Filter & Search Bar**: Toolbar with message type filter, direction filter, marked-only and regex-hits-only checkboxes, and free-text search across method names, summaries, and decoded JSON
- **Session Persistence**: Decoded messages persist to the ZAP session database (HSQLDB) so they survive restarts and session hand-offs. Messages are GZIP-compressed for storage with a 10K message retention cap
- **Marks & Notes Persistence**: Mark/unmark state and per-message free-text notes are persisted alongside messages. Notes tab added to the detail panel with Save button
- **Regex → ZAP Alerts**: Regex rules can now raise proper ZAP Alerts (configurable risk/confidence levels). De-duplicated by rule, channel, and evidence. New "Alert", "Risk", and "Confidence" columns in the regex options panel
- **Historical Decode**: Right-click actions in the WebSocket tab — "Decode as Blazor Pack" for selected messages and "Decode All Blazor Frames" for bulk decode of stored traffic
- **Invocation ↔ Completion Correlation**: SignalR invocationId is tracked to pair Invocations with Completions. New "Correlation" column in the message table with "Go to Correlated Message" popup action
- **Bulk & Report Export**: Dropdown export menu supporting all/marked/filtered messages as JSON, NDJSON, or HTML summary report (counts per type, unique methods, circuit IDs, regex findings)
- **ZAP API**: CrimsonBlazorDecoderAPI (ApiImplementor) with views for messages, message count, regex findings, and actions for clear and export. Fixes the dangling apiClientGen reference in the build config
- **Passive Scan Rule**: BlazorRegexPassiveScanRule wraps the regex engine as a WebSocket passive scan rule for integration with ZAP's standard passive-scan pipeline
- **RENDER_BATCH Diff View**: Diff tab for consecutive RENDER_BATCH messages on the same circuit showing line-based additions, removals, and unchanged content with color coding

### Changed
- BlazorPackMessage now tracks dbId, marked, notes, invocationId, and method fields
- BlazorPackDecoder sets invocationId and method on Invocation and Completion messages for both JSON and MessagePack formats
- RegexEntry extended with raiseAlert, alertRisk, and alertConfidence fields
- RegexStorage persists new alert fields; default rules for AWS, GitHub, GitLab, JWT, and Private Key now have raiseAlert=true with High risk
- OptionsRegexPanel expanded from 4 to 7 columns with combo box editors for risk/confidence levels
- ExtensionCrimsonBlazorDecoder registers database listener, API implementor, popup menus, and alert helper
- Status bar shows filtered count vs total when filters are active
- Mark/unmark actions now persist to the database immediately
- Clear action clears both in-memory messages and the database
- Version bumped from 1.0.2 to 2.0.0

## 1.0.3 - 2026-05-07

### Fixed
- Build warnings fixed

## 1.0.2 - 2026-04-26

### Changed
- Removed references to OWASP ZAP and replaced them with ZAP.

## 1.0.1 - 2026-04-24

### Fixed
- Thread safety: RegexConfig entries list now uses synchronized access to prevent concurrent modification between WebSocket observer and Swing EDT threads
- Security: BlazorPackEncoder.parseJson now validates input length to prevent OOM on oversized inputs
- Performance: DecoderUtils.escapeJson replaces String.format with fast manual hex conversion for control character escaping
- Performance: MessagePackDecoder.trySkipPrefix uses ByteBuffer slicing instead of array copying to reduce allocations
- Performance: MessagePackDecoder.looksLikeJsonString adds recursion depth limit to prevent O(n²) blowup on deeply nested structures

## 1.0.0 - 2026-04-18

### Added
- RegEx tab for defining regex rules matched against decoded message payloads
- 25 default security regex rules (email, IPv4, SA ID, credit card, AWS keys, GCP keys, GitHub tokens, GitLab tokens, JWT, private keys, Stripe, Slack, Discord, SendGrid, Twilio, Azure secrets, generic secrets)
- Regex matches highlighted in yellow in the message list table (highest priority)
- Regex matches highlighted with yellow background in the JSON detail view
- Matching rule names shown as tooltip on yellow-highlighted rows
- Regex rule persistence via ZAP XML configuration
- C->S and S->C column header click toggles all checkboxes in that column
- Tooltips on all tabs and buttons

### Changed
- Tab order: JSON, Raw, RegEx (Modify tab inserted dynamically for outgoing messages)
- Regex matching scoped to decoded data fields only — excludes timestamp, messageId, rawPayload, and raw binary data to prevent false positives
- BoundedCharSequence protects against catastrophic regex backtracking with character access limits
- Input truncated to 5000 chars for regex matching, max 100 rules enforced
- SimpleDateFormat cached as static field for render performance
- MessagePack maps use LinkedHashMap to preserve field insertion order
- Export uses UTF-8 charset explicitly
- File overwrite confirmation dialog on export
- Pretty-printed JSON output uses comma-tracking to avoid malformed trailing commas

### Removed
- API endpoint removed (was permanently disabled)

### Fixed
- Plugin icon now loads correctly (panel calls setIcon in constructor, resource path fixed)
- ExecutorService properly shut down on extension unload
- Negative indent crash in prettyPrintJson guarded with Math.max
- Invalid regex patterns show validation error in the add-rule dialog
- BoundedCharSequence.subSequence now preserves access budget

## 0.2.0 - 2026-04-11

### Added
- Blazor Pack message editing and replay - outgoing messages can now be modified in a JSON editor and sent back to the server
- BlazorPackEncoder and MessagePackEncoder for re-encoding edited messages back to binary Blazor Pack format
- API endpoint (`/crimsonblazordecoder/decode`) for programmatic decoding of Blazor Pack payloads
- Hex dump view showing raw binary payload with offset, hex bytes, and ASCII columns
- Syntax-highlighted JSON view with color-coded keys, strings, and numbers
- Message marking system for flagging messages for later reference
- Export functionality for individual messages (JSON or raw binary)
- Multi-message WebSocket frame support (frames containing multiple Blazor Pack messages)
- Auto-scroll with manual override in the message table
- Real-time status updates and message counting

## 0.1.0 - 2026-04-08

### Added
- Initial release of CrimsonBlazer add-on
- Blazor Pack message decoder
- WebSocket observer for Blazor Pack messages
- Custom UI panel for displaying decoded messages in pretty-printed JSON
