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
package com.crimsonwall.crimsonblazordecoder.regex;

/**
 * A CharSequence that fails after a set number of character reads.
 *
 * <p>This stops a slow regular expression from running without a limit. Use one object on one
 * thread only.
 */
public final class BoundedCharSequence implements CharSequence {

    /** The default number of character reads that one pattern can use. */
    public static final int DEFAULT_ACCESS_LIMIT = 100_000;

    // Reads for each input character. A quadratic pattern on the longest input still fits.
    private static final int READS_PER_CHARACTER = 6_000;

    /** Returns a read limit that grows with the input length. */
    public static int limitFor(int length) {
        return (int)
                Math.min(
                        Integer.MAX_VALUE,
                        Math.max(DEFAULT_ACCESS_LIMIT, (long) length * READS_PER_CHARACTER));
    }

    private final String delegate;

    /** The reads that remain. Sub-sequences share this budget. */
    private final int[] remaining;

    /**
     * Creates a bounded view of a string.
     *
     * @param delegate the text to read
     * @param accessLimit the number of character reads that are permitted
     */
    public BoundedCharSequence(String delegate, int accessLimit) {
        this(delegate, new int[] {accessLimit});
        this.limit = accessLimit;
    }

    private BoundedCharSequence(String delegate, int[] accessBudget) {
        this.delegate = delegate;
        this.remaining = accessBudget;
    }

    /** The permitted reads of this view. */
    private int limit;

    /** Returns the number of reads that this view used. */
    int reads() {
        return limit - Math.max(0, remaining[0]);
    }

    @Override
    public int length() {
        return delegate.length();
    }

    @Override
    public char charAt(int index) {
        if (--remaining[0] < 0) {
            throw new IllegalStateException("Regex character access limit exceeded");
        }
        return delegate.charAt(index);
    }

    @Override
    public CharSequence subSequence(int start, int end) {
        return new BoundedCharSequence(delegate.substring(start, end), remaining);
    }

    @Override
    public String toString() {
        // Matcher.group() uses this method to return the matched text.
        return delegate;
    }
}
