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
package com.ash.drishtiplatform.events.config;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.apache.coyote.ActionCode;

/**
 * Keeps the two ports apart, inside the servlet container before any filter, servlet or WebSocket upgrade:
 * <ol>
 * <li>A request path that is not plain is refused (400): percent-encoding of any kind, path parameters ({@code ;}), backslashes, empty
 *     segments and segments ending in a dot are never needed by this server, so they are not interpreted. A path outside the base path
 *     is 404.</li>
 * <li>The side is decided by the connector that accepted the connection (the admin connector or not), never by a header; the path is the
 *     decoded, normalised path the servlet container routes (first segment without case). The admin connector serves only {@code /admin} and {@code /actuator}; every
 *     other connector serves everything else and never those (404).</li>
 * <li>A declared body length over {@code limits.body-bytes} is refused (413) before any of the body is read, and the connection is closed
 *     without reading the rest.</li>
 * </ol>
 */
public final class PortGuard extends ValveBase {

    /** The request attribute holding {@link Boolean#TRUE} on the admin side, {@link Boolean#FALSE} on the public side. */
    public static final String ADMIN_SIDE = "drishti.events.admin-side";

    private final Ports ports;
    private final long bodyBytes;

    /**
     * @param ports the connectors
     * @param bodyBytes the largest declared body
     */
    public PortGuard(Ports ports, long bodyBytes) {
        super(true);
        this.ports = ports;
        this.bodyBytes = bodyBytes;
    }

    @Override
    public void invoke(Request request, Response response) throws IOException, ServletException {
        String raw = request.getRequestURI();
        if (!plain(raw)) {
            refuse(request, response, HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        String decoded = request.getDecodedRequestURI();
        String ctx = request.getContextPath() == null ? "" : request.getContextPath();
        if (decoded == null || !decoded.startsWith(ctx) || (decoded.length() > ctx.length() && decoded.charAt(ctx.length()) != '/')) {
            refuse(request, response, HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        String path = decoded.substring(ctx.length());
        boolean onAdmin = ports.isAdmin(request.getConnector());
        if (isAdminPath(path) != onAdmin) {
            refuse(request, response, HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        if (request.getContentLengthLong() > bodyBytes) {
            refuse(request, response, HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
            return;
        }
        request.setAttribute(ADMIN_SIDE, onAdmin);
        getNext().invoke(request, response);
    }

    private static void refuse(Request request, Response response, int status) throws IOException {
        // the body is never read: close the connection after the answer instead of swallowing what the client still sends
        request.getCoyoteRequest().action(ActionCode.DISABLE_SWALLOW_INPUT, null);
        response.setHeader("Connection", "close");
        response.sendError(status);
    }

    /**
     * @param path the context-relative, decoded path
     * @return whether it belongs to the admin side
     */
    public static boolean isAdminPath(String path) {
        // the first segment without case: a case-insensitive file system must not serve admin files on the public side
        int end = path.indexOf('/', 1);
        String first = (end < 0 ? path : path.substring(0, end)).toLowerCase(java.util.Locale.ROOT);
        return first.equals("/admin") || first.equals("/actuator");
    }

    /**
     * @param raw the request path as sent (not decoded)
     * @return whether it is plain: starts with a slash, printable ASCII without {@code % ; \}, no empty segment, no segment ending in a dot
     */
    public static boolean plain(String raw) {
        if (raw == null || raw.isEmpty() || raw.charAt(0) != '/') {
            return false;
        }
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch <= 0x20 || ch >= 0x7f || ch == '%' || ch == ';' || ch == '\\') {
                return false;
            }
        }
        String[] segments = raw.substring(1).split("/", -1);
        for (int i = 0; i < segments.length; i++) {
            String s = segments[i];
            boolean last = i == segments.length - 1;
            // a segment ending in a dot (".", "..", "admin.") may name another file on some file systems
            if ((s.isEmpty() && !last) || s.endsWith(".")) {
                return false;
            }
        }
        return true;
    }
}
