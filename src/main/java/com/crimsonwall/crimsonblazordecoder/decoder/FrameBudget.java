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
package com.crimsonwall.crimsonblazordecoder.decoder;

/**
 * Limits the number of values that the decoder keeps from one frame. Each frame has its own
 * object, so the object needs no lock.
 */
final class FrameBudget {

    /** The number of values that one frame can use. */
    static final int MAX_FRAME_VALUES = 300_000;

    /** Each message can always use this number of values. A large message cannot hide the next. */
    static final int MIN_MESSAGE_VALUES = 200;

    private int frameLeft = MAX_FRAME_VALUES;
    private int messageLeft = MAX_FRAME_VALUES;

    /** True when the decoder did not keep a part of the frame. */
    private boolean cut;

    /** Starts the next message of the frame. */
    void startMessage() {
        messageLeft = Math.max(MIN_MESSAGE_VALUES, frameLeft);
    }

    /** Uses one value. Returns false when the current message has no values left. */
    boolean take() {
        if (messageLeft <= 0) {
            cut = true;
            return false;
        }
        messageLeft--;
        frameLeft--;
        return true;
    }

    /** Returns the current state, for {@link #restore(long)}. */
    long mark() {
        return ((long) frameLeft << 32) | (messageLeft & 0xffffffffL);
    }

    /** Gives back the values that a failed parse used. */
    void restore(long mark) {
        frameLeft = (int) (mark >> 32);
        messageLeft = (int) mark;
    }

    /** Starts again. The decoder uses this after a failed attempt on the same frame. */
    void reset() {
        frameLeft = MAX_FRAME_VALUES;
        messageLeft = MAX_FRAME_VALUES;
        cut = false;
    }

    /** Records that the decoder did not keep a part of the frame. */
    void noteCut() {
        cut = true;
    }

    boolean isCut() {
        return cut;
    }
}
