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

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Keeps the two ports apart: the admin port serves only {@code /admin} and {@code /actuator}; the public port serves everything else and
 * never those. Runs before the WebSocket upgrade. Admin pages get a strict Content-Security-Policy (no inline script).
 */
public final class PortFilter extends OncePerRequestFilter {

    private final Ports ports;

    /** @param ports the listening ports */
    public PortFilter(Ports ports) {
        this.ports = ports;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        String path = req.getRequestURI().substring(req.getContextPath().length());
        boolean adminPath = path.equals("/admin") || path.startsWith("/admin/") || path.startsWith("/actuator");
        boolean onAdmin = req.getLocalPort() == ports.adminPort();
        if (adminPath != onAdmin) {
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
        chain.doFilter(req, res);
    }
}
