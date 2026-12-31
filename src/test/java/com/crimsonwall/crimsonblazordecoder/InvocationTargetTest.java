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

import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackDecoder;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessage;
import com.crimsonwall.crimsonblazordecoder.decoder.BlazorPackMessageType;
import org.junit.jupiter.api.Test;

/** An invocation id must not replace the method name. */
class InvocationTargetTest {

    @Test
    void readsTheTargetAfterTheInvocationId() {
        // Length prefix, then [1, {}, "0", "StartCircuit", []] in MessagePack.
        byte[] body = {
            (byte) 0x95, 0x01, (byte) 0x80, (byte) 0xa1, '0',
            (byte) 0xac, 'S', 't', 'a', 'r', 't', 'C', 'i', 'r', 'c', 'u', 'i', 't', (byte) 0x90
        };
        byte[] frame = new byte[body.length + 1];
        frame[0] = (byte) body.length;
        System.arraycopy(body, 0, frame, 1, body.length);

        BlazorPackMessage message = new BlazorPackDecoder().decode(frame, false);

        assertEquals("StartCircuit", message.getMethod());
        assertEquals(BlazorPackMessageType.CIRCUIT_START, message.getMessageType());
    }
}
