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

import java.awt.Component;
import java.awt.Container;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import javax.imageio.ImageIO;
import javax.swing.AbstractButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JScrollBar;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.JViewport;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;
import org.zaproxy.zap.utils.ZapHtmlLabel;

/** Lays out an options page in the space of the ZAP options window. It shows no window. */
final class LayoutCheck {

    static final int WIDTH = 600;
    static final int HEIGHT = 500;

    private LayoutCheck() {}

    /** Returns one line for each layout problem, for each tab of the page. */
    static List<String> problems(JComponent page, String name) {
        List<String> found = new ArrayList<>();
        // ZAP asks for this width before it gives the page a size. A wider page scrolls sideways.
        int wanted = page.getPreferredSize().width;
        if (wanted > WIDTH) {
            found.add(name + ": asks for a width of " + wanted);
            widest(page, name, found);
        }
        // ZAP keeps all pages in one stack. A wide page stretches the others for a time.
        page.setSize(2 * WIDTH + 200, HEIGHT);
        layout(page);
        int afterStretch = page.getPreferredSize().width;
        if (afterStretch > WIDTH) {
            found.add(name + ": keeps a width of " + afterStretch + " after a wide layout");
        }
        page.setSize(WIDTH, HEIGHT);
        layout(page);
        JTabbedPane tabs = firstTabs(page);
        int count = tabs == null ? 1 : tabs.getTabCount();
        for (int i = 0; i < count; i++) {
            if (tabs != null) {
                tabs.setSelectedIndex(i);
                layout(page);
            }
            check(page, page, name + "[" + i + "]", found);
            paint(page, name + "-" + i);
        }
        return found;
    }

    /** Returns the text of each label that ZAP would show as literal HTML. */
    static List<String> literalHtml(Component component) {
        List<String> found = new ArrayList<>();
        if (component instanceof JLabel label
                && !(label instanceof ZapHtmlLabel)
                && label.getText() != null
                && label.getText().startsWith("<html")) {
            found.add(label.getText());
        }
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                found.addAll(literalHtml(child));
            }
        }
        return found;
    }

    /** Names the innermost parts that ask for too much width. */
    private static boolean widest(Component c, String name, List<String> found) {
        boolean inner = false;
        if (c instanceof Container container) {
            for (Component child : container.getComponents()) {
                inner |= widest(child, name, found);
            }
        }
        boolean wide = c.getPreferredSize().width > WIDTH - 40;
        if (wide && !inner) {
            found.add(name + " wide part: " + c.getClass().getSimpleName() + " " + text(c)
                    + " " + c.getPreferredSize().width);
        }
        return wide || inner;
    }

    /** Lays out the tree. More than one pass lets wrapped text get its height. */
    private static void layout(Component root) {
        for (int pass = 0; pass < 6; pass++) {
            layoutOnce(root);
        }
    }

    private static void layoutOnce(Component component) {
        if (component instanceof Container container) {
            container.doLayout();
            for (Component child : container.getComponents()) {
                layoutOnce(child);
            }
        }
    }

    private static JTabbedPane firstTabs(Component component) {
        if (component instanceof JTabbedPane tabs) {
            return tabs;
        }
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                JTabbedPane tabs = firstTabs(child);
                if (tabs != null) {
                    return tabs;
                }
            }
        }
        return null;
    }

    private static void check(Component c, JComponent page, String name, List<String> found) {
        if (!c.isVisible() || c instanceof JScrollBar) {
            return;
        }
        String id = name + " " + c.getClass().getSimpleName() + " " + text(c);
        if (c instanceof JLabel label
                && !(c instanceof ZapHtmlLabel)
                && label.getText() != null
                && label.getText().startsWith("<html")) {
            found.add(id + ": ZAP shows this HTML as text");
        }
        boolean control =
                c instanceof JLabel
                        || c instanceof AbstractButton
                        || c instanceof JTextField
                        || c instanceof JSpinner
                        || c instanceof JComboBox
                        || c instanceof JTextArea;
        if (control && c.getParent() != null) {
            int right = SwingUtilities.convertRectangle(c.getParent(), c.getBounds(), page).x
                    + c.getWidth();
            boolean scrollsItself =
                    c instanceof JTextArea && c.getParent() instanceof JViewport;
            if (right > WIDTH && !scrollsItself) {
                found.add(id + ": ends at x=" + right);
            }
            if ((c instanceof JLabel || c instanceof AbstractButton)
                    && c.getWidth() < c.getPreferredSize().width) {
                found.add(id + ": cut, " + c.getWidth() + " < " + c.getPreferredSize().width);
            }
            if ((c instanceof JTextField || c instanceof JSpinner || c instanceof JComboBox)
                    && c.getWidth() < 40) {
                found.add(id + ": too narrow, " + c.getWidth());
            }
            if (c instanceof JTextArea area
                    && area.getLineWrap()
                    && !scrollsItself
                    && area.getHeight() < area.getPreferredSize().height) {
                found.add(id + ": text is cut at the bottom");
            }
        }
        if (c instanceof JViewport viewport) {
            Component view = viewport.getView();
            if (view != null
                    && !(view instanceof JTable)
                    && !(view instanceof JList)
                    && !(view instanceof JTextComponent)
                    && view.getWidth() > viewport.getWidth()) {
                found.add(id + ": page scrolls sideways, " + view.getWidth() + " > "
                        + viewport.getWidth());
            }
        }
        if (c instanceof Container container
                && !(c instanceof JSpinner)
                && !(c instanceof JComboBox)
                && !(c instanceof JTable)) {
            for (Component child : container.getComponents()) {
                check(child, page, name, found);
            }
        }
    }

    private static String text(Component c) {
        String text = null;
        if (c instanceof JLabel label) {
            text = label.getText();
        } else if (c instanceof AbstractButton button) {
            text = button.getText();
        } else if (c instanceof JTextArea area) {
            text = area.getText();
        }
        if (text == null) {
            return "";
        }
        return "'" + text.substring(0, Math.min(40, text.length())) + "'";
    }

    /** Writes a picture of the page when CW_PNG_DIR is set. A person can then look at it. */
    private static void paint(JComponent page, String name) {
        String dir = System.getenv("CW_PNG_DIR");
        if (dir == null) {
            return;
        }
        BufferedImage image = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_INT_RGB);
        Graphics2D graphics = image.createGraphics();
        page.paint(graphics);
        graphics.dispose();
        try {
            ImageIO.write(image, "png", new File(dir, name + ".png"));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
