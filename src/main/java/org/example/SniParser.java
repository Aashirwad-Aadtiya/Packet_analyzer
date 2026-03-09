package org.example;

import java.nio.charset.StandardCharsets;

public class SniParser {

    public static String extractSNI(byte[] payload) {
        try {
            // 1. Basic TLS Validation
            if (payload.length < 43 || payload[0] != 0x16 || payload[5] != 0x01) {
                return null;
            }

            int curr = 43; // Start after the 'Random' field in Client Hello

            // 2. Skip Session ID
            if (curr + 1 > payload.length) return null;
            int sessionIdLen = payload[curr] & 0xFF;
            curr += 1 + sessionIdLen;

            // 3. Skip Cipher Suites
            if (curr + 2 > payload.length) return null;
            int cipherSuiteLen = ((payload[curr] & 0xFF) << 8) | (payload[curr + 1] & 0xFF);
            curr += 2 + cipherSuiteLen;

            // 4. Skip Compression Methods
            if (curr + 1 > payload.length) return null;
            int compLen = payload[curr] & 0xFF;
            curr += 1 + compLen;

            // 5. Extensions Block
            if (curr + 2 > payload.length) return null;
            int extensionsLen = ((payload[curr] & 0xFF) << 8) | (payload[curr + 1] & 0xFF);
            curr += 2;

            // 6. Find the 'Server Name' Extension (Type 0x0000)
            int end = curr + extensionsLen;
            while (curr + 4 <= end) {
                int extType = ((payload[curr] & 0xFF) << 8) | (payload[curr + 1] & 0xFF);
                int extLen = ((payload[curr + 2] & 0xFF) << 8) | (payload[curr + 3] & 0xFF);
                curr += 4;

                if (extType == 0) { // 0 is the type for Server Name
                    if (curr + 5 <= end) {
                        // Skip list length and name type (0)
                        int serverNameLen = ((payload[curr + 3] & 0xFF) << 8) | (payload[curr + 4] & 0xFF);
                        return new String(payload, curr + 5, serverNameLen, StandardCharsets.UTF_8);
                    }
                }
                curr += extLen;
            }
        } catch (Exception e) {
            // Silently fail if packet is malformed
        }
        return null;
    }
}