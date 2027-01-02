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
package com.crimsonwall.crimsonblazordecoder.ui;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableCellEditor;
import javax.swing.table.TableCellRenderer;
import javax.swing.AbstractCellEditor;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractPanel;
import com.crimsonwall.crimsonblazordecoder.ExtensionCrimsonBlazorDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessageType;
import com.crimsonwall.crimsonblazordecoder.regex.RegexEntry;
import com.crimsonwall.crimsonblazordecoder.export.MessageExporter;
import com.crimsonwall.crimsonblazordecoder.regex.BoundedCharSequence;
import com.crimsonwall.crimsonblazordecoder.store.BlazorMessageStore;

/**
 * Main UI panel for displaying decoded Blazor Pack messages.
 *
 * <p>This panel shows a table of all decoded messages on the left, with a detail view on the right
 * showing the pretty-printed JSON representation of the selected message. Includes filter/search
 * toolbar, notes tab, diff tab, invocation correlation, and bulk export.
 */
@SuppressWarnings("serial")
public class CrimsonBlazorDecoderPanel extends AbstractPanel
        implements BlazorMessageStore.Listener {

    private static final long serialVersionUID = 1L;
    private static final String DATE_FORMAT_PATTERN = "HH:mm:ss.SSS";

    private ExtensionCrimsonBlazorDecoder extension;
    private MessageTableModel tableModel;
    private JTable messageTable;
    private JTextPane jsonView;
    private JTextPane rawView;
    private JTextArea modifyView;
    private JButton sendPacketButton;
    private JLabel modifyStatusLabel;
    private JPanel modifyPanel;
    private boolean modifyTabVisible = false;
    private JTabbedPane detailTabbedPane;
    private BlazorPackMessage currentMessage;

    /** The message that fills the Modify tab. The tab keeps the user text for this message. */
    private BlazorPackMessage modifyMessage;

    /** The message that fills the Notes tab. The tab keeps the user text for this message. */
    private BlazorPackMessage notesMessage;
    private boolean autoSelect = true;
    private JButton clearButton;
    private JButton exportButton;
    private JLabel statusLabel;
    private volatile boolean sendInProgress = false;
    private final java.util.concurrent.ExecutorService sendExecutor =
            java.util.concurrent.Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "CrimsonBlazorDecoder-Send");
                        t.setDaemon(true);
                        return t;
                    });

    // Marked rows tracked by model index
    private final Set<Integer> markedRows = new HashSet<>();
    private final Set<Integer> regexMatchedRows = new HashSet<>();
    private final Map<Integer, Set<String>> regexMatchDetails = new java.util.HashMap<>();

    // Correlation: invocationId → model row index (feature 3.2)
    private final Map<String, Integer> invocationToRow = new java.util.HashMap<>();
    // Reverse: model row index of Invocation → model row index of Completion
    private final Map<Integer, Integer> correlatedRows = new java.util.HashMap<>();

    // Diff: channelId → last RENDER_BATCH JSON (feature 3.5)
    private final Map<Integer, String> lastRenderBatch = new java.util.HashMap<>();
    private JPanel diffPanel;
    private JTextPane diffView;
    private boolean diffTabVisible = false;

    // Notes tab (feature 1.2)
    private JTextArea notesArea;
    private JButton saveNotesButton;
    private boolean notesTabVisible = false;

    // Filter bar (feature 3.1)
    private JComboBox<String> typeFilterCombo;
    private JComboBox<String> directionFilterCombo;
    private JCheckBox markedOnlyCheckbox;
    private JCheckBox regexHitsCheckbox;
    private JTextField searchField;

    private static final Color COLOR_MARKED = new Color(50, 205, 50); // lime green
    private static final Color COLOR_REGEX_MATCH = Color.YELLOW;
    private static final Color COLOR_CORRELATED = new Color(173, 216, 230); // light blue
    private static final int MAX_JSON_DISPLAY = 50000; // Max chars for JSON view
    private static final int MAX_HEX_DISPLAY_BYTES = 4096; // Max bytes for hex dump
    private static final int MAX_REGEX_RULES = 100; // Max regex rules allowed
    private static final DateTimeFormatter DATE_FORMAT =
            DateTimeFormatter.ofPattern(DATE_FORMAT_PATTERN).withZone(ZoneId.systemDefault());

    // JSON syntax highlighting colors (One Dark theme)
    private static final Color COLOR_KEY = new Color(224, 108, 117); // soft red
    private static final Color COLOR_STRING = new Color(152, 195, 127); // green
    private static final Color COLOR_NUMBER = new Color(209, 154, 102); // orange
    private static final Color COLOR_BOOL_NULL = new Color(198, 120, 221); // purple
    private static final Color COLOR_PUNCT = new Color(171, 178, 191); // light gray
    private static final Color COLOR_BG = new Color(40, 44, 52);

    // Diff highlighting colors
    private static final Color COLOR_DIFF_ADDED = new Color(40, 80, 40);
    private static final Color COLOR_DIFF_REMOVED = new Color(80, 30, 30);
    private static final Color COLOR_DIFF_UNCHANGED = COLOR_BG;

    private final SimpleAttributeSet attrKey = new SimpleAttributeSet();
    private final SimpleAttributeSet attrString = new SimpleAttributeSet();
    private final SimpleAttributeSet attrNumber = new SimpleAttributeSet();
    private final SimpleAttributeSet attrBoolNull = new SimpleAttributeSet();
    private final SimpleAttributeSet attrPunct = new SimpleAttributeSet();
    private final SimpleAttributeSet attrDiffAdded = new SimpleAttributeSet();
    private final SimpleAttributeSet attrDiffRemoved = new SimpleAttributeSet();
    private final SimpleAttributeSet attrDiffUnchanged = new SimpleAttributeSet();

    /**
     * Constructs the main Blazor Decoder panel.
     *
     * @param extension the parent extension that provides configuration and message-sending capabilities
     */
    @SuppressWarnings("this-escape")
    public CrimsonBlazorDecoderPanel(ExtensionCrimsonBlazorDecoder extension) {
        this.extension = extension;
        initAttributes();
        initialize();
        setIcon(ExtensionCrimsonBlazorDecoder.getIcon());
    }

    /** Release resources held by this panel. Call during extension unload. */
    public void cleanup() {
        sendExecutor.shutdownNow();
    }

    private void initAttributes() {
        StyleConstants.setFontFamily(attrKey, "Monospaced");
        StyleConstants.setFontSize(attrKey, 12);
        StyleConstants.setForeground(attrKey, COLOR_KEY);

        StyleConstants.setFontFamily(attrString, "Monospaced");
        StyleConstants.setFontSize(attrString, 12);
        StyleConstants.setForeground(attrString, COLOR_STRING);

        StyleConstants.setFontFamily(attrNumber, "Monospaced");
        StyleConstants.setFontSize(attrNumber, 12);
        StyleConstants.setForeground(attrNumber, COLOR_NUMBER);

        StyleConstants.setFontFamily(attrBoolNull, "Monospaced");
        StyleConstants.setFontSize(attrBoolNull, 12);
        StyleConstants.setForeground(attrBoolNull, COLOR_BOOL_NULL);

        StyleConstants.setFontFamily(attrPunct, "Monospaced");
        StyleConstants.setFontSize(attrPunct, 12);
        StyleConstants.setForeground(attrPunct, COLOR_PUNCT);

        // Diff attributes
        initDiffAttr(attrDiffAdded, COLOR_DIFF_ADDED, new Color(152, 195, 127));
        initDiffAttr(attrDiffRemoved, COLOR_DIFF_REMOVED, new Color(224, 108, 117));
        initDiffAttr(attrDiffUnchanged, COLOR_DIFF_UNCHANGED, COLOR_PUNCT);
    }

    private static void initDiffAttr(SimpleAttributeSet attr, Color bg, Color fg) {
        StyleConstants.setFontFamily(attr, "Monospaced");
        StyleConstants.setFontSize(attr, 12);
        StyleConstants.setBackground(attr, bg);
        StyleConstants.setForeground(attr, fg);
    }

    private void initialize() {
        setLayout(new BorderLayout());
        setName(Constant.messages.getString("crimsonblazordecoder.panel.title"));

        // Create top toolbar
        JPanel toolbar = createToolbar();
        add(toolbar, BorderLayout.NORTH);

        // Create main split pane
        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        splitPane.setDividerLocation(400);
        splitPane.setResizeWeight(0.4);

        // Left side - filter bar + message list
        JPanel leftPanel = new JPanel(new BorderLayout());
        leftPanel.add(createFilterBar(), BorderLayout.NORTH);

        JPanel listPanel = createMessageListPanel();
        leftPanel.add(listPanel, BorderLayout.CENTER);
        splitPane.setLeftComponent(leftPanel);

        // Right side - JSON detail view
        JPanel detailPanel = createDetailPanel();
        splitPane.setRightComponent(detailPanel);

        add(splitPane, BorderLayout.CENTER);

        // Create status bar
        JPanel statusBar = createStatusBar();
        add(statusBar, BorderLayout.SOUTH);
    }

    // ==================== Toolbar ====================

    private JPanel createToolbar() {
        JPanel toolbar = new JPanel(new BorderLayout());

        JLabel titleLabel = new JLabel(getName());
        titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 14f));
        toolbar.add(titleLabel, BorderLayout.WEST);

        JPanel buttonPanel = new JPanel();
        clearButton = new JButton(Constant.messages.getString("crimsonblazordecoder.button.clear"));
        clearButton.setToolTipText(Constant.messages.getString("crimsonblazordecoder.button.clear.tooltip"));
        clearButton.addActionListener(new ClearButtonListener());
        buttonPanel.add(clearButton);

        exportButton =
                new JButton(Constant.messages.getString("crimsonblazordecoder.button.export"));
        exportButton.setToolTipText(Constant.messages.getString("crimsonblazordecoder.button.export.tooltip"));
        exportButton.addActionListener(new ExportButtonListener());
        buttonPanel.add(exportButton);

        toolbar.add(buttonPanel, BorderLayout.EAST);

        return toolbar;
    }

    // ==================== Filter Bar (Feature 3.1) ====================

    private JPanel createFilterBar() {
        JPanel bar = new JPanel();
        bar.setLayout(new BoxLayout(bar, BoxLayout.X_AXIS));
        bar.setBorder(BorderFactory.createEmptyBorder(2, 5, 2, 5));

        // Type filter
        bar.add(new JLabel(Constant.messages.getString("crimsonblazordecoder.filter.type")));
        typeFilterCombo = new JComboBox<>();
        typeFilterCombo.addItem(Constant.messages.getString("crimsonblazordecoder.filter.all"));
        for (BlazorPackMessageType type : BlazorPackMessageType.values()) {
            typeFilterCombo.addItem(type.name());
        }
        typeFilterCombo.addActionListener(e -> applyFilter());
        bar.add(typeFilterCombo);

        bar.add(Box.createHorizontalStrut(8));

        // Direction filter
        bar.add(new JLabel(Constant.messages.getString("crimsonblazordecoder.filter.direction")));
        directionFilterCombo = new JComboBox<>();
        directionFilterCombo.addItem(Constant.messages.getString("crimsonblazordecoder.filter.all"));
        directionFilterCombo.addItem(Constant.messages.getString("crimsonblazordecoder.table.direction.c2s"));
        directionFilterCombo.addItem(Constant.messages.getString("crimsonblazordecoder.table.direction.s2c"));
        directionFilterCombo.addActionListener(e -> applyFilter());
        bar.add(directionFilterCombo);

        bar.add(Box.createHorizontalStrut(8));

        // Marked only
        markedOnlyCheckbox = new JCheckBox(Constant.messages.getString("crimsonblazordecoder.filter.marked"));
        markedOnlyCheckbox.addActionListener(e -> applyFilter());
        bar.add(markedOnlyCheckbox);

        bar.add(Box.createHorizontalStrut(4));

        // Regex hits only
        regexHitsCheckbox = new JCheckBox(Constant.messages.getString("crimsonblazordecoder.filter.regex"));
        regexHitsCheckbox.addActionListener(e -> applyFilter());
        bar.add(regexHitsCheckbox);

        bar.add(Box.createHorizontalStrut(8));

        // Text search
        bar.add(new JLabel(Constant.messages.getString("crimsonblazordecoder.filter.search")));
        searchField = new JTextField(15);
        searchField.setToolTipText(Constant.messages.getString("crimsonblazordecoder.filter.search.tooltip"));
        searchField.addActionListener(e -> applyFilter());
        bar.add(searchField);

        return bar;
    }

    private void applyFilter() {
        if (messageTable == null || tableModel == null) {
            return;
        }

        javax.swing.table.TableRowSorter<MessageTableModel> sorter =
                (javax.swing.table.TableRowSorter<MessageTableModel>) messageTable.getRowSorter();

        if (sorter == null) {
            return;
        }

        String selectedType = (String) typeFilterCombo.getSelectedItem();
        String selectedDir = (String) directionFilterCombo.getSelectedItem();
        boolean markedOnly = markedOnlyCheckbox.isSelected();
        boolean regexOnly = regexHitsCheckbox.isSelected();
        String searchText = searchField.getText().trim().toLowerCase();

        boolean noFilter =
                (selectedType == null || selectedType.equals(
                        Constant.messages.getString("crimsonblazordecoder.filter.all")))
                && (selectedDir == null || selectedDir.equals(
                        Constant.messages.getString("crimsonblazordecoder.filter.all")))
                && !markedOnly
                && !regexOnly
                && searchText.isEmpty();

        if (noFilter) {
            sorter.setRowFilter(null);
        } else {
            final String fType = selectedType;
            final String fDir = selectedDir;
            final boolean fMarked = markedOnly;
            final boolean fRegex = regexOnly;
            final String fSearch = searchText;

            sorter.setRowFilter(new RowFilter<MessageTableModel, Integer>() {
                @Override
                public boolean include(
                        javax.swing.RowFilter.Entry<? extends MessageTableModel, ? extends Integer> entry) {
                    int modelRow = entry.getIdentifier();
                    BlazorPackMessage msg = tableModel.getMessageAt(modelRow);
                    if (msg == null) return false;

                    // Type filter
                    if (fType != null
                            && !fType.equals(
                                    Constant.messages.getString("crimsonblazordecoder.filter.all"))) {
                        if (!msg.getMessageType().name().equals(fType)) {
                            return false;
                        }
                    }

                    // Direction filter
                    String c2s = Constant.messages.getString("crimsonblazordecoder.table.direction.c2s");
                    String s2c = Constant.messages.getString("crimsonblazordecoder.table.direction.s2c");
                    if (fDir != null && fDir.equals(c2s) && !msg.isOutgoing()) {
                        return false;
                    }
                    if (fDir != null && fDir.equals(s2c) && msg.isOutgoing()) {
                        return false;
                    }

                    // Marked only
                    if (fMarked && !msg.isMarked()) {
                        return false;
                    }

                    // Regex hits only
                    if (fRegex && !regexMatchedRows.contains(modelRow)) {
                        return false;
                    }

                    // Text search
                    if (!fSearch.isEmpty()) {
                        String method = msg.getMethod();
                        String summary = tableModel.getSummary(msg);
                        String json = msg.toDecodedJson();
                        String haystack = ((method != null ? method : "") + " "
                                + (summary != null ? summary : "") + " "
                                + (json != null ? json : "")).toLowerCase();
                        if (!haystack.contains(fSearch)) {
                            return false;
                        }
                    }

                    return true;
                }
            });
        }

        updateStatus();
    }

    // ==================== Message List ====================

    private JPanel createMessageListPanel() {
        JPanel panel = new JPanel(new BorderLayout());

        tableModel = new MessageTableModel();
        messageTable =
                new JTable(tableModel) {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public String getToolTipText(java.awt.event.MouseEvent event) {
                        int row = rowAtPoint(event.getPoint());
                        if (row < 0) return null;
                        int modelRow = convertRowIndexToModel(row);
                        Set<String> matches = regexMatchDetails.get(modelRow);
                        if (matches == null || matches.isEmpty()) return null;
                        String tooltip = String.join(", ", matches);
                        // Escape HTML entities for Swing tooltips
                        return tooltip.replace("&", "&amp;")
                                .replace("<", "&lt;")
                                .replace(">", "&gt;");
                    }
                };
        messageTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        messageTable.setAutoCreateRowSorter(true);
        messageTable.setDefaultRenderer(Object.class, new MessageTableCellRenderer());
        messageTable
                .getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                // Detect if user manually selected a row
                                int selectedRow = messageTable.getSelectedRow();
                                if (selectedRow >= 0) {
                                    int lastRow = messageTable.getRowCount() - 1;
                                    if (selectedRow == lastRow) {
                                        // User selected the last row - re-enable auto-select
                                        autoSelect = true;
                                    } else {
                                        // User selected a non-last row - disable auto-select
                                        autoSelect = false;
                                    }
                                }
                                updateDetailView();
                            }
                        });

        JScrollPane scrollPane = new JScrollPane(messageTable);
        panel.add(scrollPane, BorderLayout.CENTER);

        addTablePopupMenu();

        return panel;
    }

    private void addTablePopupMenu() {
        JPopupMenu popup = new JPopupMenu();

        messageTable.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        showPopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        showPopup(e);
                    }

                    private void showPopup(MouseEvent e) {
                        if (!e.isPopupTrigger()) return;
                        int row = messageTable.rowAtPoint(e.getPoint());
                        if (row < 0) return;

                        // Select the row under the cursor
                        messageTable.setRowSelectionInterval(row, row);
                        int modelRow = messageTable.convertRowIndexToModel(row);
                        BlazorPackMessage msg = tableModel.getMessageAt(modelRow);
                        boolean isMarked = msg != null && msg.isMarked();

                        popup.removeAll();

                        // Mark/Unmark
                        if (isMarked) {
                            JMenuItem unmarkItem = new JMenuItem(
                                    Constant.messages.getString("crimsonblazordecoder.popup.unmark"));
                            unmarkItem.addActionListener(
                                    ev -> {
                                        msg.setMarked(false);
                                        markedRows.remove(modelRow);
                                        if (msg.getDbId() >= 0 && extension.getTableBlazorMessage() != null) {
                                            extension.getTableBlazorMessage().updateMark(msg.getDbId(), false);
                                        }
                                        tableModel.fireTableRowsUpdated(row, row);
                                    });
                            popup.add(unmarkItem);
                        } else {
                            JMenuItem mark = new JMenuItem(
                                    Constant.messages.getString("crimsonblazordecoder.popup.mark"));
                            mark.addActionListener(
                                    ev -> {
                                        if (msg != null) {
                                            msg.setMarked(true);
                                            markedRows.add(modelRow);
                                            if (msg.getDbId() >= 0 && extension.getTableBlazorMessage() != null) {
                                                extension.getTableBlazorMessage().updateMark(msg.getDbId(), true);
                                            }
                                            tableModel.fireTableRowsUpdated(row, row);
                                        }
                                    });
                            popup.add(mark);
                        }

                        // Go to correlated message (feature 3.2)
                        if (correlatedRows.containsKey(modelRow)) {
                            int correlatedModelRow = correlatedRows.get(modelRow);
                            int correlatedViewRow = messageTable.convertRowIndexToView(correlatedModelRow);
                            if (correlatedViewRow >= 0) {
                                JMenuItem gotoItem = new JMenuItem(
                                        Constant.messages.getString("crimsonblazordecoder.popup.gotocorrelated"));
                                gotoItem.addActionListener(ev -> {
                                    messageTable.setRowSelectionInterval(correlatedViewRow, correlatedViewRow);
                                    messageTable.scrollRectToVisible(
                                            messageTable.getCellRect(correlatedViewRow, 0, true));
                                });
                                popup.add(gotoItem);
                            }
                        }

                        popup.show(e.getComponent(), e.getX(), e.getY());
                    }
                });
    }

    // ==================== Detail Panel ====================

    private JPanel createDetailPanel() {
        JPanel panel = new JPanel(new BorderLayout());

        JTabbedPane tabbedPane = new JTabbedPane();
        detailTabbedPane = tabbedPane;

        // JSON view with syntax highlighting and timestamp tooltips
        jsonView =
                new JTextPane() {
                    private static final long serialVersionUID = 1L;
                    private final Pattern timestampPattern =
                            Pattern.compile("\"timestamp\"\\s*:\\s*(\\d+)");

                    @Override
                    public String getToolTipText(java.awt.event.MouseEvent event) {
                        if (currentMessage == null) {
                            return null;
                        }
                        // Check if mouse is near the timestamp field
                        int offset = Math.round(viewToModel2D(event.getPoint()));
                        try {
                            String text = getDocument().getText(0, getDocument().getLength());
                            // Find the line containing the offset
                            int ls = text.lastIndexOf('\n', offset) + 1;
                            int le = text.indexOf('\n', offset);
                            if (le == -1) le = text.length();
                            String line = text.substring(ls, le);
                            Matcher m = timestampPattern.matcher(line);
                            if (m.find()) {
                                long epoch = Long.parseLong(m.group(1));
                                DateTimeFormatter fullFormat =
                                        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS")
                                                .withZone(ZoneId.systemDefault());
                                return (epoch + " = " + fullFormat.format(Instant.ofEpochMilli(epoch)))
                                        .replace("&", "&amp;")
                                        .replace("<", "&lt;")
                                        .replace(">", "&gt;");
                            }
                        } catch (Exception e) {
                            // ignore
                        }
                        return null;
                    }
                };
        jsonView.setEditable(false);
        jsonView.setBackground(COLOR_BG);
        jsonView.setCaretColor(Color.WHITE);
        JScrollPane jsonScroll = new JScrollPane(jsonView);
        tabbedPane.addTab(Constant.messages.getString("crimsonblazordecoder.tab.json"), jsonScroll);
        tabbedPane.setToolTipTextAt(0, Constant.messages.getString("crimsonblazordecoder.tab.json.tooltip"));

        // Modify tab — built but not added until an outgoing message is selected
        modifyPanel = createModifyPanel();

        // Raw hex view
        rawView = new JTextPane();
        rawView.setEditable(false);
        rawView.setBackground(COLOR_BG);
        rawView.setCaretColor(Color.WHITE);
        JScrollPane rawScroll = new JScrollPane(rawView);
        tabbedPane.addTab(Constant.messages.getString("crimsonblazordecoder.tab.raw"), rawScroll);
        tabbedPane.setToolTipTextAt(1, Constant.messages.getString("crimsonblazordecoder.tab.raw.tooltip"));

        // Notes tab (feature 1.2) — built but not added until a message is selected
        createNotesPanel();

        // Diff tab (feature 3.5) — built but not added until a RENDER_BATCH is selected
        createDiffPanel();

        addCopyPopup(jsonView);
        addCopyPopup(rawView);

        panel.add(tabbedPane, BorderLayout.CENTER);

        return panel;
    }

    private JPanel createModifyPanel() {
        JPanel panel = new JPanel(new BorderLayout(0, 4));
        panel.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));

        // Editable text area with matching dark theme
        modifyView = new JTextArea();
        // A new message must not replace the text while the user edits it.
        modifyView.addFocusListener(
                new java.awt.event.FocusAdapter() {
                    @Override
                    public void focusGained(java.awt.event.FocusEvent event) {
                        autoSelect = false;
                    }
                });
        modifyView.setFont(new Font("Monospaced", Font.PLAIN, 12));
        modifyView.setBackground(COLOR_BG);
        modifyView.setForeground(new Color(171, 178, 191));
        modifyView.setCaretColor(Color.WHITE);
        modifyView.setLineWrap(false);
        modifyView.setTabSize(2);
        JScrollPane modifyScroll = new JScrollPane(modifyView);
        panel.add(modifyScroll, BorderLayout.CENTER);

        // Bottom bar: status label + send button
        JPanel bottomBar = new JPanel();
        bottomBar.setLayout(new BoxLayout(bottomBar, BoxLayout.X_AXIS));
        bottomBar.setBorder(BorderFactory.createEmptyBorder(2, 0, 0, 0));

        modifyStatusLabel = new JLabel(" ");
        modifyStatusLabel.setFont(modifyStatusLabel.getFont().deriveFont(Font.PLAIN, 11f));
        bottomBar.add(modifyStatusLabel);
        bottomBar.add(Box.createHorizontalGlue());

        sendPacketButton =
                new JButton(
                        Constant.messages.getString("crimsonblazordecoder.modify.button.send"));
        sendPacketButton.setToolTipText(
                Constant.messages.getString("crimsonblazordecoder.modify.button.send.tooltip"));
        sendPacketButton.setEnabled(false);
        sendPacketButton.addActionListener(new SendPacketButtonListener());
        bottomBar.add(sendPacketButton);

        panel.add(bottomBar, BorderLayout.SOUTH);

        return panel;
    }

    // ==================== Notes Tab (Feature 1.2) ====================

    private void createNotesPanel() {
        notesArea = new JTextArea(8, 40);
        notesArea.setFont(new Font("Monospaced", Font.PLAIN, 12));
        notesArea.setLineWrap(true);
        notesArea.setWrapStyleWord(true);
        JScrollPane notesScroll = new JScrollPane(notesArea);

        JPanel notesPanel = new JPanel(new BorderLayout(4, 4));
        notesPanel.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        notesPanel.add(notesScroll, BorderLayout.CENTER);

        JPanel notesButtonBar = new JPanel(new BorderLayout());
        saveNotesButton = new JButton(
                Constant.messages.getString("crimsonblazordecoder.notes.button.save"));
        saveNotesButton.setToolTipText(
                Constant.messages.getString("crimsonblazordecoder.notes.button.save.tooltip"));
        saveNotesButton.addActionListener(e -> saveNotes());
        notesButtonBar.add(saveNotesButton, BorderLayout.EAST);
        notesPanel.add(notesButtonBar, BorderLayout.SOUTH);
    }

    private void saveNotes() {
        if (currentMessage == null) return;
        String notes = notesArea.getText();
        currentMessage.setNotes(notes);
        if (currentMessage.getDbId() >= 0 && extension.getTableBlazorMessage() != null) {
            extension.getTableBlazorMessage().updateNotes(currentMessage.getDbId(), notes);
        }
    }

    private void showNotesTab() {
        if (!notesTabVisible) {
            detailTabbedPane.addTab(
                    Constant.messages.getString("crimsonblazordecoder.tab.notes"),
                    null,
                    notesArea.getParent() != null
                            ? (JPanel) ((JScrollPane) notesArea.getParent().getParent()).getParent()
                            : new JPanel(),
                    Constant.messages.getString("crimsonblazordecoder.tab.notes.tooltip"));
            notesTabVisible = true;
        }
    }

    // ==================== Diff Tab (Feature 3.5) ====================

    private void createDiffPanel() {
        diffView = new JTextPane();
        diffView.setEditable(false);
        diffView.setBackground(COLOR_BG);
        diffView.setCaretColor(Color.WHITE);
        JScrollPane diffScroll = new JScrollPane(diffView);
        diffPanel = new JPanel(new BorderLayout());
        diffPanel.add(diffScroll, BorderLayout.CENTER);
    }

    private void showDiffTab(BlazorPackMessage message) {
        int channelId = message.getMessageId();
        String currentJson = message.toPrettyJson();
        String previousJson = lastRenderBatch.get(channelId);

        // Store current for next time
        lastRenderBatch.put(channelId, currentJson);

        if (previousJson == null) {
            // No previous batch to diff against
            if (diffTabVisible) {
                detailTabbedPane.remove(diffPanel);
                diffTabVisible = false;
            }
            return;
        }

        // Compute diff
        List<TextDiffUtil.DiffLine> diffLines = TextDiffUtil.diff(previousJson, currentJson);
        renderDiff(diffLines);

        if (!diffTabVisible) {
            int insertAt = detailTabbedPane.indexOfComponent(rawView.getParent()) + 1;
            detailTabbedPane.insertTab(
                    Constant.messages.getString("crimsonblazordecoder.tab.diff"),
                    null,
                    diffPanel,
                    Constant.messages.getString("crimsonblazordecoder.tab.diff.tooltip"),
                    insertAt);
            diffTabVisible = true;
        }
    }

    private void renderDiff(List<TextDiffUtil.DiffLine> diffLines) {
        StyledDocument doc = diffView.getStyledDocument();
        try {
            doc.remove(0, doc.getLength());
        } catch (Exception e) {
            return;
        }

        // Summary header
        String summary = TextDiffUtil.getSummary(diffLines);
        try {
            SimpleAttributeSet headerAttr = new SimpleAttributeSet();
            StyleConstants.setFontFamily(headerAttr, "Monospaced");
            StyleConstants.setFontSize(headerAttr, 11);
            StyleConstants.setForeground(headerAttr, COLOR_PUNCT);
            doc.insertString(doc.getLength(), summary + "\n\n", headerAttr);
        } catch (Exception e) {
            // ignore
        }

        for (TextDiffUtil.DiffLine line : diffLines) {
            SimpleAttributeSet attr;
            String prefix;
            switch (line.getType()) {
                case ADDED:
                    attr = attrDiffAdded;
                    prefix = "+ ";
                    break;
                case REMOVED:
                    attr = attrDiffRemoved;
                    prefix = "- ";
                    break;
                default:
                    attr = attrDiffUnchanged;
                    prefix = "  ";
                    break;
            }
            appendText(doc, prefix + line.getContent() + "\n", attr);
        }
    }

    // ==================== Status Bar ====================

    private JPanel createStatusBar() {
        JPanel panel = new JPanel(new BorderLayout());
        statusLabel = new JLabel(Constant.messages.getString("crimsonblazordecoder.status.ready"));
        statusLabel.setBorder(javax.swing.BorderFactory.createEmptyBorder(2, 5, 2, 5));
        panel.add(statusLabel, BorderLayout.WEST);
        return panel;
    }

    // ==================== Message Management ====================

    @Override
    public void messageAdded(BlazorPackMessage message, Set<String> matches) {
        SwingUtilities.invokeLater(
                () -> {
                    appendRow(message, matches);
                    updateStatus();

                    if (autoSelect) {
                        int lastRow = messageTable.getRowCount() - 1;
                        if (lastRow >= 0) {
                            messageTable.setRowSelectionInterval(lastRow, lastRow);
                            messageTable.scrollRectToVisible(
                                    messageTable.getCellRect(lastRow, 0, true));
                        }
                    }
                });
    }

    @Override
    public void messagesRemoved(List<BlazorPackMessage> removed) {
        Set<BlazorPackMessage> gone = new HashSet<>(removed);
        SwingUtilities.invokeLater(
                () -> {
                    // The removed rows are not always the first rows. Remove each block.
                    int end = tableModel.getRowCount();
                    while (end > 0) {
                        if (!gone.contains(tableModel.getMessageAt(end - 1))) {
                            end--;
                            continue;
                        }
                        int start = end - 1;
                        while (start > 0 && gone.contains(tableModel.getMessageAt(start - 1))) {
                            start--;
                        }
                        tableModel.removeRange(start, end - start);
                        end = start;
                    }
                    updateStatus();
                });
    }

    @Override
    public void messagesReplaced(
            List<BlazorPackMessage> messages, List<Set<String>> matches) {
        SwingUtilities.invokeLater(
                () -> {
                    resetRows();
                    for (int i = 0; i < messages.size(); i++) {
                        appendRow(messages.get(i), matches.get(i));
                    }
                    updateStatus();
                });
    }

    @Override
    public void messagesCleared() {
        SwingUtilities.invokeLater(this::resetRows);
    }

    /** Adds one row and updates the row state. Call on the UI thread. */
    private void appendRow(BlazorPackMessage message, Set<String> matches) {
        if (tableModel.getRowCount() >= BlazorMessageStore.MAX_MESSAGES) {
            tableModel.removeOldest();
        }
        tableModel.addMessage(message);

        int modelRow = tableModel.getRowCount() - 1;

        // Restore the mark of a saved message.
        if (message.isMarked()) {
            markedRows.add(modelRow);
        }

        if (!matches.isEmpty()) {
            regexMatchedRows.add(modelRow);
            regexMatchDetails.put(modelRow, matches);
        }

        // Correlation (feature 3.2)
        String invId = message.getInvocationId();
        if (invId != null) {
            if (message.getMessageType() == BlazorPackMessageType.JS_INTEROP
                    || message.getMessageType() == BlazorPackMessageType.ON_RENDER_COMPLETED) {
                // This is an Invocation. Keep it for the later Completion.
                invocationToRow.put(invId, modelRow);
            } else if (message.getMessageType() == BlazorPackMessageType.COMPLETION) {
                // This is a Completion. Connect it with the Invocation.
                Integer invRow = invocationToRow.get(invId);
                if (invRow != null) {
                    correlatedRows.put(invRow, modelRow);
                    correlatedRows.put(modelRow, invRow);
                    tableModel.fireTableRowsUpdated(invRow, invRow);
                }
            }
        }
    }

    /** Removes all rows and all row state. Call on the UI thread. */
    private void resetRows() {
        // Clear the row state first. The table event then reads empty sets.
        markedRows.clear();
        regexMatchedRows.clear();
        regexMatchDetails.clear();
        invocationToRow.clear();
        correlatedRows.clear();
        lastRenderBatch.clear();
        tableModel.clear();
        autoSelect = true;
        currentMessage = null;
        notesMessage = null;
        updateStatus();
        jsonView.setText("");
        rawView.setText("");
        updateModifyView(null);
    }

    /**
     * Returns the messages that the table shows after the filters, in view order.
     *
     * <p>The method reads the table on the UI thread. Any thread can call it.
     */
    public List<BlazorPackMessage> getVisibleMessages() {
        List<BlazorPackMessage> visible = new ArrayList<>();
        Runnable read =
                () -> {
                    for (int i = 0; i < messageTable.getRowCount(); i++) {
                        visible.add(
                                tableModel.getMessageAt(messageTable.convertRowIndexToModel(i)));
                    }
                };
        if (SwingUtilities.isEventDispatchThread()) {
            read.run();
        } else {
            try {
                SwingUtilities.invokeAndWait(read);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new IllegalStateException(e.getCause());
            }
        }
        return visible;
    }

    // ==================== Detail View Update ====================

    /** Update the detail view based on selected message. */
    private void updateDetailView() {
        int selectedRow = messageTable.getSelectedRow();
        if (selectedRow < 0) {
            currentMessage = null;
            jsonView.setText("");
            rawView.setText("");
            updateModifyView(null);
            return;
        }

        int modelRow = messageTable.convertRowIndexToModel(selectedRow);
        currentMessage = tableModel.getMessageAt(modelRow);

        String json = currentMessage.toPrettyJson();
        if (json.length() > MAX_JSON_DISPLAY) {
            json =
                    json.substring(0, MAX_JSON_DISPLAY)
                            + "\n  // ... truncated ("
                            + json.length()
                            + " chars total)";
        }
        highlightJson(json);
        // Only highlight regex matches in the JSON text if the row is flagged as a match
        if (regexMatchedRows.contains(modelRow)) {
            highlightRegexMatches(json);
        }
        jsonView.setCaretPosition(0);

        highlightHexDump(currentMessage.getRawPayload());
        rawView.setCaretPosition(0);

        updateModifyView(currentMessage);

        // Update notes. A table change must not replace the text that the user types.
        if (currentMessage != notesMessage) {
            notesMessage = currentMessage;
            notesArea.setText(currentMessage.getNotes() != null ? currentMessage.getNotes() : "");
        }

        // Diff tab for RENDER_BATCH (feature 3.5)
        if (currentMessage.getMessageType() == BlazorPackMessageType.RENDER_BATCH) {
            showDiffTab(currentMessage);
        } else {
            if (diffTabVisible) {
                detailTabbedPane.remove(diffPanel);
                diffTabVisible = false;
            }
        }
    }

    /** Show or hide the Modify tab and populate it based on the currently selected message. */
    private void updateModifyView(BlazorPackMessage message) {
        boolean shouldShow =
                message != null
                        && message.isOutgoing()
                        && message.getRawPayload() != null
                        && !message.getRawPayload().isEmpty();

        // The table selects the same message again after it removes old rows. Keep the edit.
        if (shouldShow && modifyTabVisible && message == modifyMessage) {
            boolean active = extension.isChannelActive(message.getMessageId());
            modifyView.setEditable(active);
            sendPacketButton.setEnabled(active && !sendInProgress);
            return;
        }
        modifyMessage = shouldShow ? message : null;
        modifyStatusLabel.setText(" ");

        if (shouldShow && !modifyTabVisible) {
            detailTabbedPane.insertTab(
                    Constant.messages.getString("crimsonblazordecoder.tab.modify"),
                    null,
                    modifyPanel,
                    Constant.messages.getString("crimsonblazordecoder.tab.modify.tooltip"),
                    1);
            modifyTabVisible = true;
        } else if (!shouldShow && modifyTabVisible) {
            if (detailTabbedPane.getSelectedComponent() == modifyPanel) {
                detailTabbedPane.setSelectedIndex(0);
            }
            detailTabbedPane.remove(modifyPanel);
            modifyTabVisible = false;
        }

        if (!shouldShow) {
            modifyView.setText("");
            modifyView.setEditable(false);
            sendPacketButton.setEnabled(false);
            return;
        }

        modifyView.setForeground(new Color(171, 178, 191));
        modifyView.setText(prettyPrintJson(message.getRawPayload()));
        modifyView.setCaretPosition(0);
        modifyView.setEditable(extension.isChannelActive(message.getMessageId()));
        sendPacketButton.setEnabled(extension.isChannelActive(message.getMessageId()));
    }

    /**
     * Pretty-print a JSON string with 2-space indentation. No syntax colouring — just formatted
     * text suitable for the editable Modify tab.
     */
    private String prettyPrintJson(String json) {
        if (json == null || json.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        int indent = 0;
        boolean inString = false;
        boolean escape = false;

        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);

            if (escape) {
                out.append(c);
                // Handle backslash-u-XXXX — consume all 4 hex digits as part of the escape sequence
                if (c == 'u' && i + 4 < json.length()) {
                    out.append(json, i + 1, i + 5);
                    i += 4;
                }
                escape = false;
                continue;
            }

            if (c == '\\' && inString) {
                out.append(c);
                escape = true;
                continue;
            }

            if (c == '"') {
                inString = !inString;
                out.append(c);
                continue;
            }

            if (inString) {
                out.append(c);
                continue;
            }

            // Outside strings — format whitespace
            switch (c) {
                case '{':
                case '[':
                    out.append(c);
                    indent += 2;
                    out.append('\n');
                    out.append(" ".repeat(indent));
                    break;
                case '}':
                case ']':
                    indent = Math.max(0, indent - 2);
                    out.append('\n');
                    out.append(" ".repeat(indent));
                    out.append(c);
                    break;
                case ',':
                    out.append(c);
                    out.append('\n');
                    out.append(" ".repeat(indent));
                    break;
                case ':':
                    out.append(c);
                    out.append(' ');
                    break;
                default:
                    if (!Character.isWhitespace(c)) {
                        out.append(c);
                    }
                    break;
            }
        }
        return out.toString();
    }

    // ==================== JSON Highlighting ====================

    /**
     * Render JSON with syntax highlighting into the jsonView JTextPane.
     */
    private void highlightJson(String json) {
        StyledDocument doc = jsonView.getStyledDocument();
        try {
            doc.remove(0, doc.getLength());
        } catch (Exception e) {
            return;
        }

        if (json == null || json.isEmpty()) {
            return;
        }

        int i = 0;
        int len = json.length();
        StringBuilder segment = new StringBuilder(256);
        SimpleAttributeSet currentAttr = null;

        while (i < len) {
            char c = json.charAt(i);
            SimpleAttributeSet attr;
            int advance;

            // Whitespace
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
                attr = attrPunct;
                advance = 1;
            }
            // Structural characters
            else if (c == '{' || c == '}' || c == '[' || c == ']' || c == ':' || c == ',') {
                attr = attrPunct;
                advance = 1;
            }
            // String (could be key or value)
            else if (c == '"') {
                int start = i;
                i++; // skip opening quote
                while (i < len) {
                    char sc = json.charAt(i);
                    if (sc == '\\' && i + 1 < len) {
                        i += 2;
                    } else if (sc == '"') {
                        i++; // skip closing quote
                        break;
                    } else {
                        i++;
                    }
                }
                // Peek ahead to check if this string is a key
                boolean isKey = false;
                int peek = i;
                while (peek < len && json.charAt(peek) == ' ') {
                    peek++;
                }
                if (peek < len && json.charAt(peek) == ':') {
                    isKey = true;
                }
                attr = isKey ? attrKey : attrString;
                // Flush any pending segment with different style first
                if (currentAttr != null && currentAttr != attr && segment.length() > 0) {
                    appendText(doc, segment.toString(), currentAttr);
                    segment.setLength(0);
                }
                currentAttr = attr;
                segment.append(json, start, i);
                continue;
            }
            // Number
            else if (c == '-' || (c >= '0' && c <= '9')) {
                int start = i;
                while (i < len) {
                    char nc = json.charAt(i);
                    if (nc == '-' || nc == '+' || nc == '.'
                            || nc == 'e' || nc == 'E'
                            || (nc >= '0' && nc <= '9')) {
                        i++;
                    } else {
                        break;
                    }
                }
                attr = attrNumber;
                if (currentAttr != null && currentAttr != attr && segment.length() > 0) {
                    appendText(doc, segment.toString(), currentAttr);
                    segment.setLength(0);
                }
                currentAttr = attr;
                segment.append(json, start, i);
                continue;
            }
            // Boolean or null
            else if (json.startsWith("true", i)) {
                attr = attrBoolNull;
                if (currentAttr != null && currentAttr != attr && segment.length() > 0) {
                    appendText(doc, segment.toString(), currentAttr);
                    segment.setLength(0);
                }
                currentAttr = attr;
                segment.append("true");
                i += 4;
                continue;
            } else if (json.startsWith("false", i)) {
                attr = attrBoolNull;
                if (currentAttr != null && currentAttr != attr && segment.length() > 0) {
                    appendText(doc, segment.toString(), currentAttr);
                    segment.setLength(0);
                }
                currentAttr = attr;
                segment.append("false");
                i += 5;
                continue;
            } else if (json.startsWith("null", i)) {
                attr = attrBoolNull;
                if (currentAttr != null && currentAttr != attr && segment.length() > 0) {
                    appendText(doc, segment.toString(), currentAttr);
                    segment.setLength(0);
                }
                currentAttr = attr;
                segment.append("null");
                i += 4;
                continue;
            }
            // Fallback: single char
            else {
                attr = attrPunct;
                advance = 1;
            }

            // Batch: same style -> append to segment; different style -> flush and start new
            if (currentAttr != attr) {
                if (segment.length() > 0 && currentAttr != null) {
                    appendText(doc, segment.toString(), currentAttr);
                    segment.setLength(0);
                }
                currentAttr = attr;
            }
            segment.append(c);
            i += advance;
        }

        // Flush remaining
        if (segment.length() > 0 && currentAttr != null) {
            appendText(doc, segment.toString(), currentAttr);
        }
    }

    /** Install a right-click context menu with Copy on a JTextPane. */
    private void addCopyPopup(JTextPane textPane) {
        JPopupMenu popup = new JPopupMenu();
        JMenuItem copyItem = new JMenuItem(Constant.messages.getString("crimsonblazordecoder.popup.copy"));
        copyItem.addActionListener(
                e -> {
                    String selected = textPane.getSelectedText();
                    if (selected != null && !selected.isEmpty()) {
                        Toolkit.getDefaultToolkit()
                                .getSystemClipboard()
                                .setContents(new StringSelection(selected), null);
                    }
                });
        popup.add(copyItem);

        textPane.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        showPopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        showPopup(e);
                    }

                    private void showPopup(MouseEvent e) {
                        if (e.isPopupTrigger()) {
                            copyItem.setEnabled(
                                    textPane.getSelectedText() != null
                                            && !textPane.getSelectedText().isEmpty());
                            popup.show(e.getComponent(), e.getX(), e.getY());
                        }
                    }
                });
    }

    private void appendText(StyledDocument doc, String text, SimpleAttributeSet attr) {
        try {
            doc.insertString(doc.getLength(), text, attr);
        } catch (Exception e) {
            // ignore
        }
    }

    // ==================== Regex Highlighting ====================

    /** Attribute set for regex match background highlight. */
    private static final SimpleAttributeSet attrRegexHighlight = new SimpleAttributeSet();

    static {
        StyleConstants.setBackground(attrRegexHighlight, COLOR_REGEX_MATCH);
    }

    /**
     * Apply yellow background highlighting to regex matches in the displayed JSON.
     */
    private void highlightRegexMatches(String displayedJson) {
        if (currentMessage == null) return;

        int dataKeyIdx = displayedJson.indexOf("\"data\":");
        if (dataKeyIdx < 0) return;
        int sectionStart = displayedJson.indexOf('{', dataKeyIdx);
        if (sectionStart < 0) return;
        int sectionEnd = findMatchingBrace(displayedJson, sectionStart);
        if (sectionEnd < 0) return;

        String dataSection = displayedJson.substring(sectionStart, sectionEnd + 1);

        StyledDocument doc = jsonView.getStyledDocument();
        boolean outgoing = currentMessage.isOutgoing();

        List<RegexEntry> entries = outgoing
            ? extension.getRegexConfig().getActiveC2SEntries()
            : extension.getRegexConfig().getActiveS2CEntries();

        for (RegexEntry entry : entries) {
            Pattern p = entry.getCompiledPattern();
            if (p == null) continue;

            try {
                // This runs on the UI thread. Use the limit of one rule input.
                CharSequence bounded = new BoundedCharSequence(
                        dataSection,
                        BoundedCharSequence.limitFor(BlazorPackMessage.MAX_RULE_PART));
                Matcher m = p.matcher(bounded);
                while (m.find()) {
                    int start = sectionStart + m.start();
                    int end = sectionStart + m.end();
                    if (start >= 0 && end > start && end <= doc.getLength()) {
                        doc.setCharacterAttributes(start, end - start, attrRegexHighlight, false);
                    }
                }
            } catch (IllegalStateException e) {
                // Character budget exceeded — skip this pattern
            } catch (Exception e) {
                // Other errors — skip
            }
        }
    }

    /** Find the index of the closing brace that matches the opening brace at {@code openIdx}. */
    private static int findMatchingBrace(String text, int openIdx) {
        int depth = 0;
        boolean inString = false;
        boolean escape = false;
        for (int i = openIdx; i < text.length(); i++) {
            char c = text.charAt(i);
            if (escape) {
                escape = false;
                continue;
            }
            if (c == '\\' && inString) {
                escape = true;
                continue;
            }
            if (c == '"') {
                inString = !inString;
                continue;
            }
            if (inString) continue;
            if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) return i;
            }
        }
        return -1;
    }

    // ==================== Hex Dump ====================

    // Hex dump attribute sets
    private final SimpleAttributeSet attrOffset = new SimpleAttributeSet();
    private final SimpleAttributeSet attrHex = new SimpleAttributeSet();
    private final SimpleAttributeSet attrAscii = new SimpleAttributeSet();
    private final SimpleAttributeSet attrSeparator = new SimpleAttributeSet();

    private static final Color COLOR_OFFSET = new Color(92, 99, 112); // dim gray
    private static final Color COLOR_HEX = new Color(152, 195, 127); // green
    private static final Color COLOR_ASCII = new Color(97, 175, 239); // blue
    private static final Color COLOR_SEP = new Color(92, 99, 112); // dim gray
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    {
        StyleConstants.setFontFamily(attrOffset, "Monospaced");
        StyleConstants.setFontSize(attrOffset, 12);
        StyleConstants.setForeground(attrOffset, COLOR_OFFSET);

        StyleConstants.setFontFamily(attrHex, "Monospaced");
        StyleConstants.setFontSize(attrHex, 12);
        StyleConstants.setForeground(attrHex, COLOR_HEX);

        StyleConstants.setFontFamily(attrAscii, "Monospaced");
        StyleConstants.setFontSize(attrAscii, 12);
        StyleConstants.setForeground(attrAscii, COLOR_ASCII);

        StyleConstants.setFontFamily(attrSeparator, "Monospaced");
        StyleConstants.setFontSize(attrSeparator, 12);
        StyleConstants.setForeground(attrSeparator, COLOR_SEP);
    }

    /** Render a hex dump with offset, hex bytes, and ASCII columns into the rawView pane. */
    private void highlightHexDump(String rawPayload) {
        StyledDocument doc = rawView.getStyledDocument();
        try {
            doc.remove(0, doc.getLength());
        } catch (Exception e) {
            return;
        }

        int selectedRow = messageTable.getSelectedRow();
        if (selectedRow < 0) return;
        int modelRow = messageTable.convertRowIndexToModel(selectedRow);
        BlazorPackMessage message = tableModel.getMessageAt(modelRow);
        byte[] bytes = message.getRawBytes();

        if (bytes == null || bytes.length == 0) {
            if (rawPayload != null && !rawPayload.isEmpty()) {
                appendText(doc, rawPayload, attrHex);
            }
            return;
        }

        int bytesPerRow = 16;
        int displayBytes = Math.min(bytes.length, MAX_HEX_DISPLAY_BYTES);
        int totalRows = (displayBytes + bytesPerRow - 1) / bytesPerRow;

        for (int row = 0; row < totalRows; row++) {
            int rowOffset = row * bytesPerRow;

            StringBuilder leftBuf = new StringBuilder(70);
            leftBuf.append(String.format("%08x  ", rowOffset));
            for (int col = 0; col < bytesPerRow; col++) {
                if (col == 8) leftBuf.append(' ');
                int idx = rowOffset + col;
                if (idx < bytes.length) {
                    int b = bytes[idx] & 0xFF;
                    leftBuf.append(HEX_CHARS[(b >> 4) & 0x0F]);
                    leftBuf.append(HEX_CHARS[b & 0x0F]);
                    leftBuf.append(' ');
                } else {
                    leftBuf.append("   ");
                }
            }
            leftBuf.append(' ').append('|');
            appendText(doc, leftBuf.toString(), attrHex);

            StringBuilder asciiBuf = new StringBuilder(18);
            for (int col = 0; col < bytesPerRow; col++) {
                int idx = rowOffset + col;
                if (idx < bytes.length) {
                    int b = bytes[idx] & 0xFF;
                    asciiBuf.append(b >= 0x20 && b < 0x7f ? (char) b : '.');
                } else {
                    asciiBuf.append(' ');
                }
            }
            asciiBuf.append('|').append('\n');
            appendText(doc, asciiBuf.toString(), attrAscii);
        }

        if (displayBytes < bytes.length) {
            appendText(doc, String.format(
                    "%n%d of %d bytes shown (truncated)%n", displayBytes, bytes.length), attrOffset);
        } else {
            appendText(doc, String.format("%n%d bytes total%n", bytes.length), attrOffset);
        }
    }

    // ==================== Status ====================

    /** Update the status label. */
    private void updateStatus() {
        int total = tableModel.getRowCount();
        int visible = messageTable.getRowCount();
        if (total == visible) {
            statusLabel.setText(
                    Constant.messages.getString(
                            "crimsonblazordecoder.status.messages", total));
        } else {
            statusLabel.setText(
                    Constant.messages.getString(
                            "crimsonblazordecoder.status.filtered", visible, total));
        }
    }

    // ==================== Table Model ====================

    /** Table model for Blazor Pack messages. */
    @SuppressWarnings("serial")
    private class MessageTableModel extends AbstractTableModel {

        private static final long serialVersionUID = 1L;

        private List<BlazorPackMessage> messages = new ArrayList<>();

        private final String[] columnNames = {
            Constant.messages.getString("crimsonblazordecoder.table.time"),
            Constant.messages.getString("crimsonblazordecoder.table.type"),
            Constant.messages.getString("crimsonblazordecoder.table.direction"),
            Constant.messages.getString("crimsonblazordecoder.table.summary"),
            Constant.messages.getString("crimsonblazordecoder.table.correlation")
        };

        @Override
        public int getRowCount() {
            return messages.size();
        }

        @Override
        public int getColumnCount() {
            return columnNames.length;
        }

        @Override
        public String getColumnName(int column) {
            return columnNames[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            BlazorPackMessage message = messages.get(rowIndex);

            switch (columnIndex) {
                case 0: // Time
                    return DATE_FORMAT.format(Instant.ofEpochMilli(message.getTimestamp()));
                case 1: // Type
                    return message.getMessageType().toString();
                case 2: // Direction
                    return message.isOutgoing()
                            ? Constant.messages.getString("crimsonblazordecoder.table.direction.c2s")
                            : Constant.messages.getString("crimsonblazordecoder.table.direction.s2c");
                case 3: // Summary
                    return getSummary(message);
                case 4: // Correlation
                    if (correlatedRows.containsKey(rowIndex)) {
                        int corrRow = correlatedRows.get(rowIndex);
                        String arrow = message.getMessageType() == BlazorPackMessageType.COMPLETION
                                ? "←" : "→";
                        return arrow + " #" + (corrRow + 1);
                    }
                    return "";
                default:
                    return "";
            }
        }

        String getSummary(BlazorPackMessage message) {
            return MessageExporter.summaryOf(message);
        }

        public void addMessage(BlazorPackMessage message) {
            messages.add(message);
            fireTableRowsInserted(messages.size() - 1, messages.size() - 1);
        }

        public void removeOldest() {
            if (messages.isEmpty()) {
                return;
            }
            // Remove 10% (at least 1) to amortise the O(n) index shifting cost
            removeRange(0, Math.max(1, BlazorMessageStore.MAX_MESSAGES / 10));
        }

        /** Removes a block of rows and moves the row state with the rows after it. */
        void removeRange(int from, int count) {
            int removeCount = Math.min(count, messages.size() - from);
            if (removeCount <= 0) {
                return;
            }

            messages.subList(from, from + removeCount).clear();

            // Rows before the block stay. Rows in the block go. Later rows move up.
            java.util.function.IntUnaryOperator move =
                    row -> row < from ? row : row < from + removeCount ? -1 : row - removeCount;

            moveRows(markedRows, move);
            moveRows(regexMatchedRows, move);

            Map<Integer, Set<String>> movedDetails = new java.util.HashMap<>();
            regexMatchDetails.forEach(
                    (row, names) -> {
                        int newRow = move.applyAsInt(row);
                        if (newRow >= 0) movedDetails.put(newRow, names);
                    });
            regexMatchDetails.clear();
            regexMatchDetails.putAll(movedDetails);

            // Move the correlation maps
            Map<String, Integer> movedInvocations = new java.util.HashMap<>();
            invocationToRow.forEach(
                    (id, row) -> {
                        int newRow = move.applyAsInt(row);
                        if (newRow >= 0) movedInvocations.put(id, newRow);
                    });
            invocationToRow.clear();
            invocationToRow.putAll(movedInvocations);

            Map<Integer, Integer> movedCorrelated = new java.util.HashMap<>();
            correlatedRows.forEach(
                    (key, value) -> {
                        int newKey = move.applyAsInt(key);
                        int newValue = move.applyAsInt(value);
                        if (newKey >= 0 && newValue >= 0) movedCorrelated.put(newKey, newValue);
                    });
            correlatedRows.clear();
            correlatedRows.putAll(movedCorrelated);

            fireTableRowsDeleted(from, from + removeCount - 1);
        }

        private void moveRows(Set<Integer> rows, java.util.function.IntUnaryOperator move) {
            Set<Integer> moved = new HashSet<>();
            for (Integer row : rows) {
                int newRow = move.applyAsInt(row);
                if (newRow >= 0) moved.add(newRow);
            }
            rows.clear();
            rows.addAll(moved);
        }

        public BlazorPackMessage getMessageAt(int row) {
            return messages.get(row);
        }

        public void clear() {
            messages.clear();
            fireTableDataChanged();
        }
    }

    // ==================== Cell Renderer ====================

    /** Custom cell renderer for the message table. */
    private class MessageTableCellRenderer extends DefaultTableCellRenderer {

        private static final long serialVersionUID = 1L;

        {
            // Cell text comes from traffic. Swing must not read it as HTML.
            putClientProperty("html.disable", Boolean.TRUE);
        }

        private final Color COLOR_RENDER_BATCH = new Color(200, 230, 255);
        private final Color COLOR_JS_INTEROP = new Color(200, 255, 200);
        private final Color COLOR_ERROR_BG = new Color(255, 200, 200);

        @Override
        public Component getTableCellRendererComponent(
                JTable table,
                Object value,
                boolean isSelected,
                boolean hasFocus,
                int row,
                int column) {

            Component c =
                    super.getTableCellRendererComponent(
                            table, value, isSelected, hasFocus, row, column);

            if (!isSelected) {
                int modelRow = table.convertRowIndexToModel(row);

                // Apply base colors first: marked > type-based > default
                if (markedRows.contains(modelRow)) {
                    c.setBackground(COLOR_MARKED);
                } else {
                    BlazorPackMessage message = tableModel.getMessageAt(modelRow);

                    switch (message.getMessageType()) {
                        case RENDER_BATCH:
                            c.setBackground(COLOR_RENDER_BATCH);
                            break;
                        case JS_INTEROP:
                            c.setBackground(COLOR_JS_INTEROP);
                            break;
                        case ERROR:
                            c.setBackground(COLOR_ERROR_BG);
                            break;
                        default:
                            c.setBackground(Color.WHITE);
                    }
                }

                // Yellow regex highlight applied last — overrides all other colors
                if (regexMatchedRows.contains(modelRow)) {
                    c.setBackground(COLOR_REGEX_MATCH);
                }
            }

            setHorizontalAlignment(column == 3 ? SwingConstants.LEFT : SwingConstants.CENTER);

            return c;
        }
    }

    // ==================== Action Listeners ====================

    /** Action listener for the clear button. */
    private class ClearButtonListener implements ActionListener {

        @Override
        public void actionPerformed(ActionEvent e) {
            int confirm =
                    JOptionPane.showConfirmDialog(
                            CrimsonBlazorDecoderPanel.this,
                            Constant.messages.getString("crimsonblazordecoder.confirm.clear"),
                            Constant.messages.getString("crimsonblazordecoder.confirm.clear.title"),
                            JOptionPane.YES_NO_OPTION);

            if (confirm == JOptionPane.YES_OPTION) {
                extension.clearDecodedMessages();
            }
        }
    }

    /** Action listener for the Send to Server button in the Modify tab. */
    private class SendPacketButtonListener implements ActionListener {

        @Override
        public void actionPerformed(ActionEvent e) {
            if (currentMessage == null || !currentMessage.isOutgoing()) {
                return;
            }

            String editedJson = modifyView.getText().trim();
            if (editedJson.isEmpty()) {
                modifyStatusLabel.setForeground(Color.RED);
                modifyStatusLabel.setText(
                        Constant.messages.getString(
                                "crimsonblazordecoder.modify.send.parseerror", "empty input"));
                return;
            }

            sendPacketButton.setEnabled(false);
            sendInProgress = true;
            modifyStatusLabel.setForeground(new Color(171, 178, 191));
            modifyStatusLabel.setText(
                    Constant.messages.getString("crimsonblazordecoder.modify.send.sending"));

            int channelId = currentMessage.getMessageId();
            boolean isBinary = currentMessage.isBinary();

            sendExecutor.submit(
                    () -> {
                        String statusText;
                        Color statusColor;
                        try {
                            extension.sendModifiedPacket(channelId, editedJson, isBinary);
                            statusText =
                                    Constant.messages.getString(
                                            "crimsonblazordecoder.modify.send.success");
                            statusColor = new Color(152, 195, 127); // green
                        } catch (ExtensionCrimsonBlazorDecoder.SendBlockedException ex) {
                            // The ZAP mode or scope refused the send. Show the reason.
                            statusText = Constant.messages.getString(ex.getMessageKey());
                            statusColor = Color.RED;
                        } catch (IllegalStateException ex) {
                            statusText =
                                    Constant.messages.getString(
                                            "crimsonblazordecoder.modify.send.noconnection");
                            statusColor = Color.RED;
                        } catch (IllegalArgumentException ex) {
                            statusText =
                                    MessageFormat.format(
                                            Constant.messages.getString(
                                                    "crimsonblazordecoder.modify.send.parseerror"),
                                            ex.getMessage());
                            statusColor = Color.RED;
                        } catch (Exception ex) {
                            statusText =
                                    MessageFormat.format(
                                            Constant.messages.getString(
                                                    "crimsonblazordecoder.modify.send.error"),
                                            ex.getMessage());
                            statusColor = Color.RED;
                        }

                        final String finalStatus = statusText;
                        final Color finalColor = statusColor;
                        SwingUtilities.invokeLater(
                                () -> {
                                    modifyStatusLabel.setForeground(finalColor);
                                    modifyStatusLabel.setText(finalStatus);
                                    sendInProgress = false;
                                    sendPacketButton.setEnabled(true);
                                });
                    });
        }
    }

    /** Action listener for the export button — supports single and bulk export. */
    private class ExportButtonListener implements ActionListener {

        @Override
        public void actionPerformed(ActionEvent e) {
            JPopupMenu exportMenu = new JPopupMenu();

            JMenuItem exportSelected = new JMenuItem(
                    Constant.messages.getString("crimsonblazordecoder.export.selected.json"));
            exportSelected.addActionListener(ev -> exportSingleMessage());
            exportMenu.add(exportSelected);

            JMenuItem exportAllJson = new JMenuItem(
                    Constant.messages.getString("crimsonblazordecoder.export.all.json"));
            exportAllJson.addActionListener(ev -> exportBulk("json", "all"));
            exportMenu.add(exportAllJson);

            JMenuItem exportMarkedJson = new JMenuItem(
                    Constant.messages.getString("crimsonblazordecoder.export.marked.json"));
            exportMarkedJson.addActionListener(ev -> exportBulk("json", "marked"));
            exportMenu.add(exportMarkedJson);

            JMenuItem exportAllNdjson = new JMenuItem(
                    Constant.messages.getString("crimsonblazordecoder.export.all.ndjson"));
            exportAllNdjson.addActionListener(ev -> exportBulk("ndjson", "all"));
            exportMenu.add(exportAllNdjson);

            JMenuItem exportHtml = new JMenuItem(
                    Constant.messages.getString("crimsonblazordecoder.export.html"));
            exportHtml.addActionListener(ev -> exportBulk("html", "all"));
            exportMenu.add(exportHtml);

            exportMenu.show(exportButton, 0, exportButton.getHeight());
        }
    }

    private void exportSingleMessage() {
        int selectedRow = messageTable.getSelectedRow();
        if (selectedRow < 0) {
            JOptionPane.showMessageDialog(
                    this,
                    Constant.messages.getString("crimsonblazordecoder.export.noselection"),
                    Constant.messages.getString("crimsonblazordecoder.export.dialog.title"),
                    JOptionPane.WARNING_MESSAGE);
            return;
        }

        int modelRow = messageTable.convertRowIndexToModel(selectedRow);
        BlazorPackMessage message = tableModel.getMessageAt(modelRow);
        boolean isJsonTab = detailTabbedPane.getSelectedIndex() == 0;

        javax.swing.JFileChooser fileChooser = new javax.swing.JFileChooser();
        String exportTitle = Constant.messages.getString("crimsonblazordecoder.export.dialog.title");
        if (isJsonTab) {
            fileChooser.setDialogTitle(
                    Constant.messages.getString("crimsonblazordecoder.export.json.title"));
            fileChooser.setSelectedFile(
                    new File(
                            "blazor_message_"
                                    + message.getMessageId()
                                    + "_"
                                    + message.getTimestamp()
                                    + ".json"));
            fileChooser.setFileFilter(
                    new javax.swing.filechooser.FileNameExtensionFilter(
                            Constant.messages.getString("crimsonblazordecoder.export.extension.json"),
                            "json"));
        } else {
            fileChooser.setDialogTitle(
                    Constant.messages.getString("crimsonblazordecoder.export.raw.title"));
            fileChooser.setSelectedFile(
                    new File(
                            "blazor_message_"
                                    + message.getMessageId()
                                    + "_"
                                    + message.getTimestamp()
                                    + ".raw"));
            fileChooser.setFileFilter(
                    new javax.swing.filechooser.FileNameExtensionFilter(
                            Constant.messages.getString("crimsonblazordecoder.export.extension.raw"),
                            "raw"));
        }

        int userSelection = fileChooser.showSaveDialog(this);
        if (userSelection == javax.swing.JFileChooser.APPROVE_OPTION) {
            File file = fileChooser.getSelectedFile();

            if (file.exists()) {
                int overwrite = JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString("crimsonblazordecoder.export.confirm.overwrite"),
                        Constant.messages.getString("crimsonblazordecoder.export.confirm.overwrite.title"),
                        JOptionPane.YES_NO_OPTION);
                if (overwrite != JOptionPane.YES_OPTION) return;
            }

            if (isJsonTab) {
                if (!file.getName().endsWith(".json")) {
                    file = new File(file.getAbsolutePath() + ".json");
                }
                try (OutputStreamWriter writer =
                        new OutputStreamWriter(
                                new FileOutputStream(file),
                                StandardCharsets.UTF_8)) {
                    writer.write(message.toPrettyJson());
                    JOptionPane.showMessageDialog(
                            this,
                            MessageFormat.format(
                                    Constant.messages.getString("crimsonblazordecoder.export.success"),
                                    file.getName()),
                            exportTitle,
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(
                            this,
                            MessageFormat.format(
                                    Constant.messages.getString("crimsonblazordecoder.export.failed"),
                                    ex.getMessage()),
                            Constant.messages.getString("crimsonblazordecoder.export.error.title"),
                            JOptionPane.ERROR_MESSAGE);
                }
            } else {
                if (!file.getName().endsWith(".raw")) {
                    file = new File(file.getAbsolutePath() + ".raw");
                }
                byte[] rawBytes = message.getRawBytes();
                if (rawBytes == null) {
                    JOptionPane.showMessageDialog(
                            this,
                            Constant.messages.getString("crimsonblazordecoder.export.norawdata"),
                            Constant.messages.getString("crimsonblazordecoder.export.error.title"),
                            JOptionPane.WARNING_MESSAGE);
                    return;
                }
                try (java.io.FileOutputStream fos = new FileOutputStream(file)) {
                    fos.write(rawBytes);
                    JOptionPane.showMessageDialog(
                            this,
                            MessageFormat.format(
                                    Constant.messages.getString("crimsonblazordecoder.export.success"),
                                    file.getName()),
                            exportTitle,
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(
                            this,
                            MessageFormat.format(
                                    Constant.messages.getString("crimsonblazordecoder.export.failed"),
                                    ex.getMessage()),
                            Constant.messages.getString("crimsonblazordecoder.export.error.title"),
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }
    }

    private void exportBulk(String format, String scope) {
        javax.swing.JFileChooser fileChooser = new javax.swing.JFileChooser();
        String ext = format.equals("html") ? "html" : format.equals("ndjson") ? "ndjson" : "json";
        fileChooser.setSelectedFile(new File("blazor_export_" + System.currentTimeMillis() + "." + ext));
        fileChooser.setFileFilter(
                new javax.swing.filechooser.FileNameExtensionFilter(
                        ext.toUpperCase() + " Files (*." + ext + ")", ext));

        if (fileChooser.showSaveDialog(this) == javax.swing.JFileChooser.APPROVE_OPTION) {
            File file = fileChooser.getSelectedFile();
            if (!file.getName().endsWith("." + ext)) {
                file = new File(file.getAbsolutePath() + "." + ext);
            }
            try {
                String filePath = extension.exportMessages(format, scope);
                if (filePath != null) {
                    // Copy from temp to chosen location
                    java.nio.file.Files.copy(
                            java.nio.file.Paths.get(filePath),
                            file.toPath(),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    JOptionPane.showMessageDialog(
                            this,
                            MessageFormat.format(
                                    Constant.messages.getString("crimsonblazordecoder.export.success"),
                                    file.getName()),
                            Constant.messages.getString("crimsonblazordecoder.export.dialog.title"),
                            JOptionPane.INFORMATION_MESSAGE);
                }
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(
                        this,
                        MessageFormat.format(
                                Constant.messages.getString("crimsonblazordecoder.export.failed"),
                                ex.getMessage()),
                        Constant.messages.getString("crimsonblazordecoder.export.error.title"),
                        JOptionPane.ERROR_MESSAGE);
            }
        }
    }
}
