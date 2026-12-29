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

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.web.filter.OncePerRequestFilter;

/**
 * After {@link PortGuard} has chosen the side: security headers (admin pages get a strict Content-Security-Policy, no inline script), a
 * body without a declared length cut off at {@code limits.body-bytes}, and the caller's address made known to the WebSocket handshake
 * (which runs inside this filter's call) for key throttling. A request the guard did not see is refused (404).
 */
public final class PortFilter extends OncePerRequestFilter {

    private static final ThreadLocal<String> ADDRESS = new ThreadLocal<>();

    private static final String CLIENT = PortFilter.class.getName() + ".client";

    private static final String SECURE = PortFilter.class.getName() + ".secure";
    private static final ThreadLocal<Boolean> SECURE_NOW = new ThreadLocal<>();

    private final long bodyBytes;
    private final ClientAddress clients;

    /** @param bodyBytes the largest body @param clients which address a request counts under */
    public PortFilter(long bodyBytes, ClientAddress clients) {
        this.bodyBytes = bodyBytes;
        this.clients = clients;
    }

    /** @return the client's address ({@link ClientAddress}) of a request that came through this filter, else its TCP peer */
    public static String client(HttpServletRequest req) {
        return req.getAttribute(CLIENT) instanceof String a ? a : req.getRemoteAddr();
    }

    /** @return the address of the request this thread is handling inside the filter, or null */
    public static String currentAddress() {
        return ADDRESS.get();
    }

    /** @return true when the request came over TLS to this server, or to a trusted proxy that says so */
    public static boolean secure(HttpServletRequest req) {
        return req.isSecure() || Boolean.TRUE.equals(req.getAttribute(SECURE));
    }

    /** @return {@link #secure} of the request this thread is handling inside the filter; false outside it */
    public static boolean currentSecure() {
        return Boolean.TRUE.equals(SECURE_NOW.get());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        Object side = req.getAttribute(PortGuard.ADMIN_SIDE);
        if (!(side instanceof Boolean onAdmin)) {
            res.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        res.setHeader("X-Content-Type-Options", "nosniff");
        if (onAdmin) {
            res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                    + "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
            res.setHeader("Referrer-Policy", "no-referrer");
            res.setHeader("Cache-Control", "no-store");
        }
        HttpServletRequest r = req.getContentLengthLong() < 0 ? new Limited(req, bodyBytes) : req;
        String address = clients.resolve(req.getRemoteAddr(), Collections.list(req.getHeaders("X-Forwarded-For")));
        req.setAttribute(CLIENT, address);
        ADDRESS.set(address);
        req.setAttribute(SECURE, clients.forwardedHttps(req.getRemoteAddr(), Collections.list(req.getHeaders("X-Forwarded-Proto"))));
        SECURE_NOW.set(secure(req));
        try {
            chain.doFilter(r, res);
        } finally {
            ADDRESS.remove();
            SECURE_NOW.remove();
        }
    }

    /** Thrown when a body without a declared length passes the limit. */
    public static final class BodyTooLarge extends IOException {
        private static final long serialVersionUID = 1L;

        BodyTooLarge(long limit) {
            super("the request body is larger than " + limit + " bytes");
        }
    }

    /** A request whose body stream stops with {@link BodyTooLarge} past the limit. */
    private static final class Limited extends HttpServletRequestWrapper {
        private final long limit;
        private ServletInputStream in;
        private BufferedReader reader;

        Limited(HttpServletRequest req, long limit) {
            super(req);
            this.limit = limit;
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            if (in == null) {
                in = new Counting(super.getInputStream(), limit);
            }
            return in;
        }

        @Override
        public BufferedReader getReader() throws IOException {
            if (reader == null) {
                String enc = getCharacterEncoding();
                Charset cs = enc == null ? StandardCharsets.UTF_8 : Charset.forName(enc);
                reader = new BufferedReader(new InputStreamReader(getInputStream(), cs));
            }
            return reader;
        }
    }

    private static final class Counting extends ServletInputStream {
        private final ServletInputStream in;
        private final long limit;
        private long count;

        Counting(ServletInputStream in, long limit) {
            this.in = in;
            this.limit = limit;
        }

        private int counted(int n) throws BodyTooLarge {
            if (n > 0) {
                count += n;
                if (count > limit) {
                    throw new BodyTooLarge(limit);
                }
            }
            return n;
        }

        @Override
        public int read() throws IOException {
            int b = in.read();
            if (b >= 0) {
                counted(1);
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            return counted(in.read(b, off, len));
        }

        @Override
        public boolean isFinished() {
            return in.isFinished();
        }

        @Override
        public boolean isReady() {
            return in.isReady();
        }

        @Override
        public void setReadListener(ReadListener listener) {
            in.setReadListener(listener);
        }
    }
}
