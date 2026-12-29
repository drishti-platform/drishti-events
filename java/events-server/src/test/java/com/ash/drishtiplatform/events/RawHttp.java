/*
 * Drishti Events · signals between the applications of one person or one group.
 *
 * Copyright (c) 2026 Ashutosh Sinha <ajsinha@gmail.com>.
 * All rights reserved.
 *
 * PROPRIETARY AND CONFIDENTIAL.
 *
 * This file is the confidential and proprietary property of Ashutosh Sinha.
 * Unauthorised copying, use, modification, distribution or disclosure of this
 * file, via any medium, is strictly prohibited except with the express prior
 * written permission of the copyright holder.
 *
 * See the LICENSE file in the root of this repository for the full terms.
 */
package com.ash.drishtiplatform.events;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/** An HTTP/1.1 client for tests that sends the request line and headers exactly as written (no normalising of the path). */
final class RawHttp {

    /** An answer. @param status the status code @param head the status line and headers @param body the body as text */
    record Answer(int status, String head, String body) {
    }

    private RawHttp() {
    }

    /**
     * @param port the port on 127.0.0.1
     * @param method the method
     * @param target the request target, exactly as sent
     * @param headers extra header lines ("Name: value"), may be empty
     * @param body the body, or null
     * @return the answer
     * @throws Exception when the socket fails or times out (5 s)
     */
    static Answer call(int port, String method, String target, String[] headers, byte[] body) throws Exception {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 3000);
            s.setSoTimeout(5000);
            StringBuilder h = new StringBuilder(method).append(' ').append(target).append(" HTTP/1.1\r\n");
            boolean host = false;
            for (String line : headers) {
                host |= line.regionMatches(true, 0, "Host:", 0, 5);
                h.append(line).append("\r\n");
            }
            if (!host) {
                h.append("Host: 127.0.0.1:").append(port).append("\r\n");
            }
            if (body != null) {
                h.append("Content-Length: ").append(body.length).append("\r\n");
            }
            h.append("Connection: close\r\n\r\n");
            OutputStream out = s.getOutputStream();
            out.write(h.toString().getBytes(StandardCharsets.ISO_8859_1));
            if (body != null) {
                out.write(body);
            }
            out.flush();
            return read(s.getInputStream());
        }
    }

    /**
     * Sends the head as written (it must end with an empty line), then the body bytes, and reads the answer.
     * @param port the port on 127.0.0.1
     * @param head the request line and headers, each ending in CRLF, and the final CRLF
     * @param body bytes sent after the head, may be empty
     * @return the answer
     * @throws Exception when the socket fails or times out (5 s)
     */
    static Answer rawCall(int port, String head, byte[] body) throws Exception {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 3000);
            s.setSoTimeout(5000);
            OutputStream out = s.getOutputStream();
            out.write(head.getBytes(StandardCharsets.ISO_8859_1));
            out.write(body);
            out.flush();
            return read(s.getInputStream());
        }
    }

    private static Answer read(InputStream in) throws Exception {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        try {
            for (int n; (n = in.read(buf)) > 0;) {
                all.write(buf, 0, n);
            }
        } catch (java.net.SocketException e) {
            // the server may reset after answering a request it refused before reading the body
            if (all.size() == 0) {
                throw e;
            }
        }
        String text = all.toString(StandardCharsets.ISO_8859_1);
        int split = text.indexOf("\r\n\r\n");
        String head = split < 0 ? text : text.substring(0, split);
        String body = split < 0 ? "" : text.substring(split + 4);
        String[] first = head.split(" ", 3);
        return new Answer(first.length > 1 ? Integer.parseInt(first[1]) : -1, head, body);
    }
}
