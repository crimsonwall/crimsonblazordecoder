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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Simple line-based diff utility for comparing two text strings.
 *
 * <p>Uses a longest-common-subsequence approach to identify added, removed, and unchanged lines.
 * Designed for RENDER_BATCH diff view where the texts are structured JSON strings.
 */
public final class TextDiffUtil {

    private TextDiffUtil() {
        // Utility class
    }

    /** The largest text that the diff compares. */
    static final int MAX_DIFF_LINES = 3_000;

    /** Represents a single diff line with its type. */
    public static class DiffLine {

        /** The type of change for this line. */
        public enum Type {
            /** Line exists in both texts. */
            UNCHANGED,
            /** Line exists only in the new text (addition). */
            ADDED,
            /** Line exists only in the old text (removal). */
            REMOVED
        }

        private final Type type;
        private final String content;

        /**
         * Creates a diff line.
         *
         * @param type the change type
         * @param content the line content
         */
        public DiffLine(Type type, String content) {
            this.type = type;
            this.content = content;
        }

        /** Returns the change type. */
        public Type getType() {
            return type;
        }

        /** Returns the line content. */
        public String getContent() {
            return content;
        }
    }

    /**
     * Computes a line-based diff between two texts.
     *
     * @param oldText the original text (may be null)
     * @param newText the new text (may be null)
     * @return list of diff lines representing the changes
     */
    public static List<DiffLine> diff(String oldText, String newText) {
        List<DiffLine> result = new ArrayList<>();

        if (oldText == null && newText == null) {
            return result;
        }
        if (oldText == null) {
            for (String line : newText.split("\n")) {
                result.add(new DiffLine(DiffLine.Type.ADDED, line));
            }
            return result;
        }
        if (newText == null) {
            for (String line : oldText.split("\n")) {
                result.add(new DiffLine(DiffLine.Type.REMOVED, line));
            }
            return result;
        }

        String[] oldLines = oldText.split("\n", -1);
        String[] newLines = newText.split("\n", -1);

        // The table needs one cell for each line pair. A large batch uses too much memory.
        if (oldLines.length > MAX_DIFF_LINES || newLines.length > MAX_DIFF_LINES) {
            result.add(
                    new DiffLine(
                            DiffLine.Type.UNCHANGED,
                            "No diff: more than " + MAX_DIFF_LINES + " lines."));
            return result;
        }

        // Compute LCS table
        int[][] lcs = computeLcsTable(oldLines, newLines);

        // Backtrack to produce diff
        backtrack(result, oldLines, newLines, lcs, oldLines.length, newLines.length);

        return result;
    }

    private static int[][] computeLcsTable(String[] oldLines, String[] newLines) {
        int m = oldLines.length;
        int n = newLines.length;
        int[][] dp = new int[m + 1][n + 1];

        for (int i = 1; i <= m; i++) {
            for (int j = 1; j <= n; j++) {
                if (oldLines[i - 1].equals(newLines[j - 1])) {
                    dp[i][j] = dp[i - 1][j - 1] + 1;
                } else {
                    dp[i][j] = Math.max(dp[i - 1][j], dp[i][j - 1]);
                }
            }
        }
        return dp;
    }

    private static void backtrack(
            List<DiffLine> result,
            String[] oldLines,
            String[] newLines,
            int[][] dp,
            int i,
            int j) {

        // Collect in reverse order, then reverse
        List<DiffLine> reverse = new ArrayList<>();
        backtrackReverse(reverse, oldLines, newLines, dp, i, j);

        // Reverse to get correct order
        for (int k = reverse.size() - 1; k >= 0; k--) {
            result.add(reverse.get(k));
        }
    }

    private static void backtrackReverse(
            List<DiffLine> result,
            String[] oldLines,
            String[] newLines,
            int[][] dp,
            int i,
            int j) {

        while (i > 0 && j > 0) {
            if (oldLines[i - 1].equals(newLines[j - 1])) {
                result.add(new DiffLine(DiffLine.Type.UNCHANGED, oldLines[i - 1]));
                i--;
                j--;
            } else if (dp[i - 1][j] >= dp[i][j - 1]) {
                result.add(new DiffLine(DiffLine.Type.REMOVED, oldLines[i - 1]));
                i--;
            } else {
                result.add(new DiffLine(DiffLine.Type.ADDED, newLines[j - 1]));
                j--;
            }
        }

        while (i > 0) {
            result.add(new DiffLine(DiffLine.Type.REMOVED, oldLines[i - 1]));
            i--;
        }
        while (j > 0) {
            result.add(new DiffLine(DiffLine.Type.ADDED, newLines[j - 1]));
            j--;
        }
    }

    /**
     * Returns a human-readable summary of the diff.
     *
     * @param diffLines the diff lines
     * @return summary string like "5 added, 3 removed, 42 unchanged"
     */
    public static String getSummary(List<DiffLine> diffLines) {
        int added = 0;
        int removed = 0;
        int unchanged = 0;
        for (DiffLine line : diffLines) {
            switch (line.getType()) {
                case ADDED: added++; break;
                case REMOVED: removed++; break;
                case UNCHANGED: unchanged++; break;
            }
        }
        return String.format("+%d / -%d / %d unchanged", added, removed, unchanged);
    }
}
