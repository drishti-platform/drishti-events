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
package com.ash.drishtiplatform.events.transport;

import java.io.IOException;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import com.ash.drishtiplatform.events.audit.Audit;
import com.ash.drishtiplatform.events.config.EventsProperties;
import com.ash.drishtiplatform.events.config.PortFilter;
import com.ash.drishtiplatform.events.health.EventsMetrics;
import com.ash.drishtiplatform.events.protocol.Frames;
import com.ash.drishtiplatform.events.security.KeyAttempts;
import com.ash.drishtiplatform.events.security.Registry;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;

/**
 * The contract's Server-Sent Events transport ({@code fetch}), for pages and networks where a WebSocket cannot pass:
 * <ul>
 * <li>{@code POST /events/stream} with {@code Accept: text/event-stream}, the person's token (or a service key) in
 *     {@code Authorization: Bearer}, and a body {@code {"hello": {...}, "subs": [...]}}. The answer is the stream: each event is named by a
 *     frame's {@code t} and carries the frame; {@code : hb} comments keep it alive.</li>
 * <li>{@code POST /events/send} with {@code Events-Session: <welcome.session>} and a JSON array of frames ({@code sub}, {@code unsub},
 *     {@code pub}, {@code replay}, {@code auth}, ...): {@code 202}, the results arrive on the stream.</li>
 * </ul>
 * The same checks as the WebSocket: a registered Origin (none only with a service key), the token at {@code hello}, https unless
 * {@code allow-insecure}. A send must come from the stream's own Origin. Cross-origin calls are answered (CORS) for registered origins
 * only, without cookies: there is no cookie sign-in, ever.
 */
@RestController
public class SseController {

    private final Broker broker;
    private final Registry registry;
    private final EventsProperties props;
    private final Audit audit;
    private final EventsMetrics metrics;
    private final KeyAttempts attempts;

    /**
     * @param broker the broker
     * @param registry apps and services
     * @param props settings
     * @param audit audit trail
     * @param metrics metrics
     * @param attempts wrong keys per address
     */
    public SseController(Broker broker, Registry registry, EventsProperties props, Audit audit, EventsMetrics metrics, KeyAttempts attempts) {
        this.broker = broker;
        this.registry = registry;
        this.props = props;
        this.audit = audit;
        this.metrics = metrics;
        this.attempts = attempts;
    }

    /**
     * Opens a stream.
     * @param body {"hello": {...}, "subs": [...]}
     * @param origin the Origin header
     * @param authorization "Bearer <person token or service key>"
     * @param req the request
     * @param res the response
     * @return the stream, or null after a refusal written to the response
     * @throws IOException when the refusal cannot be written
     */
    @PostMapping(path = "/events/stream")
    public SseEmitter stream(@RequestBody(required = false) String body, @RequestHeader(name = "Origin", required = false) String origin,
            @RequestHeader(name = "Authorization", required = false) String authorization, HttpServletRequest req, HttpServletResponse res) throws IOException {
        String org = origin == null || origin.isEmpty() ? null : origin;
        EventsProperties.App app = org == null ? null : registry.appForOrigin(org);
        if (org != null && app == null) {
            metrics.connectionRefused("origin");
            audit.write("refused", Map.of("reason", "origin", "origin", org.length() > 200 ? org.substring(0, 200) : org, "transport", "sse",
                    "address", PortFilter.client(req)));
            return refuse(res, 403, "this origin is not registered");
        }
        if (!props.allowInsecure() && !req.isSecure() && !"https".equalsIgnoreCase(req.getHeader("X-Forwarded-Proto"))) {
            return refuse(res, 403, "this server takes https:// only");
        }
        if (body == null || body.length() > props.limits().frameBytes()) {
            return refuse(res, body == null ? 400 : 413, "the body must be {hello, subs} within the frame size");
        }
        JsonNode root;
        try {
            root = Frames.JSON.readTree(body);
        } catch (Exception e) {
            root = null;
        }
        if (root == null || !root.isObject() || !root.path("hello").isObject() || !(root.path("subs").isArray() || root.path("subs").isMissingNode())) {
            return refuse(res, 400, "the body must be {hello, subs}");
        }
        String bearer = authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7) ? authorization.substring(7).trim() : null;
        EventsProperties.Service service = null;
        if (bearer != null) {
            // a key is counted and paused exactly as at the WebSocket handshake; a signed token (three parts) is checked at hello
            String address = PortFilter.client(req);
            if (attempts.blocked(address)) {
                return refuse(res, 429, "too many wrong keys from this address; try again later");
            }
            service = registry.serviceByKey(bearer);
            if (service == null && bearer.chars().filter(ch -> ch == '.').count() != 2) {
                attempts.failed(address);
                metrics.connectionRefused("service-key");
                audit.write("refused", Map.of("reason", "service-key", "transport", "sse", "address", address));
                return refuse(res, 401, "the service key is not known");
            }
        }
        Broker.Handshake hs = new Broker.Handshake(org, app, service, false, service == null ? bearer : null, false, PortFilter.client(req));
        SseEmitter emitter = new SseEmitter(0L);
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("X-Accel-Buffering", "no");
        Connection c = broker.open(new SseSink(emitter, props.protocol().heartbeatMs(), hs, System.currentTimeMillis()), hs);
        emitter.onCompletion(() -> broker.closed(c));
        emitter.onTimeout(() -> broker.closed(c));
        emitter.onError(e -> broker.closed(c));
        ArrayNode frames = Frames.JSON.createArrayNode();
        frames.add(root.get("hello"));
        root.path("subs").forEach(frames::add);
        broker.onText(c, Frames.text(frames), hs);
        return emitter;
    }

    /** Writes a refusal as JSON; the stream method then returns null (the request is handled). */
    private static SseEmitter refuse(HttpServletResponse res, int status, String words) throws IOException {
        res.setStatus(status);
        res.setContentType("application/json");
        res.setCharacterEncoding("UTF-8");
        res.getWriter().write(Frames.text(Frames.JSON.createObjectNode().put("error", words)));
        return null;
    }

    /**
     * Frames from the page of an open stream.
     * @param body a JSON array of frames (or one frame)
     * @param session the stream's session
     * @param origin the Origin header
     * @return 202, or a refusal
     */
    @PostMapping(path = "/events/send")
    public ResponseEntity<Object> send(@RequestBody(required = false) String body, @RequestHeader(name = "Events-Session", required = false) String session,
            @RequestHeader(name = "Origin", required = false) String origin) {
        Connection c = session == null || session.isBlank() ? null : broker.streamBySession(session);
        if (c == null) {
            return ResponseEntity.status(404).body(Map.of("error", "no open stream has this session"));
        }
        String org = origin == null || origin.isEmpty() ? null : origin;
        if (c.origin() != null && !c.origin().equals(org)) {
            return ResponseEntity.status(403).body(Map.of("error", "a send must come from the stream's own origin"));
        }
        if (body == null || body.isBlank()) {
            return ResponseEntity.status(400).body(Map.of("error", "the body must be a JSON array of frames"));
        }
        if (body.length() > props.limits().frameBytes()) {
            return ResponseEntity.status(413).body(Map.of("error", "the body is larger than " + props.limits().frameBytes() + " bytes"));
        }
        broker.onText(c, body, ((SseSink) c.sink()).handshake());
        return ResponseEntity.accepted().build();
    }
}
