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
package com.ash.drishtiplatform.events.client;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * A thin Java client of Drishti Events (events contract v1 over a WebSocket): the JDK's own WebSocket and Jackson, no Spring. A person's
 * application signs in with a token (OIDC access token or ticket); a service with its key. It resubscribes after a reconnect, resuming each
 * stream where it was, and drops repeated message ids.
 *
 * <pre>
 * EventsClient c = EventsClient.builder(URI.create("wss://events.example.org/events")).serviceKey(System.getenv("MY_KEY")).build();
 * c.connect().join();
 * c.publish("group.risk.run.finished", Map.of("run", "R-42"), "run", "run.finished").join();
 * </pre>
 */
public final class EventsClient implements AutoCloseable {

    /** The connection's state. */
    public enum State { CONNECTING, OPEN, CLOSED }

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int SEEN_IDS = 2000;

    private final URI url;
    private final String origin;
    private final Supplier<String> token;
    private final String serviceKey;
    private final String clientName;
    private final boolean reconnect;
    private final Consumer<State> onState;
    private final Consumer<EventsException> onError;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(Thread.ofVirtual().name("events-client").factory());
    private final ReentrantLock sendLock = new ReentrantLock();
    private final Map<String, Subscription> subs = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<Void>> pending = new ConcurrentHashMap<>();
    private final Map<String, long[]> positions = new ConcurrentHashMap<>();
    private final Map<String, String> epochs = new ConcurrentHashMap<>();
    private final Map<String, Boolean> seen = java.util.Collections.synchronizedMap(new LinkedHashMap<>(256, 0.75f, false) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> e) {
            return size() > SEEN_IDS;
        }
    });
    private final AtomicLong subIds = new AtomicLong();
    private volatile WebSocket ws;
    private volatile CompletableFuture<?> sendChain = CompletableFuture.completedFuture(null);
    private volatile CompletableFuture<JsonNode> welcome = new CompletableFuture<>();
    private volatile String session;
    private volatile State state = State.CLOSED;
    private volatile boolean closing;
    private volatile boolean noReconnect;
    private volatile int attempts;

    private EventsClient(Builder b) {
        this.url = b.url;
        this.origin = b.origin;
        this.token = b.token;
        this.serviceKey = b.serviceKey;
        this.clientName = b.clientName;
        this.reconnect = b.reconnect;
        this.onState = b.onState;
        this.onError = b.onError;
    }

    /**
     * @param url the events address, for example wss://events.example.org/events
     * @return a builder
     */
    public static Builder builder(URI url) {
        return new Builder(url);
    }

    /** Builds a client. */
    public static final class Builder {
        private final URI url;
        private String origin;
        private Supplier<String> token = () -> null;
        private String serviceKey;
        private String clientName = "drishti-events-java/0.1.0";
        private boolean reconnect = true;
        private Consumer<State> onState = s -> { };
        private Consumer<EventsException> onError = e -> { };

        private Builder(URI url) {
            this.url = url;
        }

        /** @param o the Origin header (a registered application's origin) @return this */
        public Builder origin(String o) {
            this.origin = o;
            return this;
        }

        /** @param t gives the person's token, asked at each connect and when the server wants a fresh one @return this */
        public Builder token(Supplier<String> t) {
            this.token = t;
            return this;
        }

        /** @param k a service key (sent in Authorization at the handshake) @return this */
        public Builder serviceKey(String k) {
            this.serviceKey = k;
            return this;
        }

        /** @param name the client's name in hello @return this */
        public Builder clientName(String name) {
            this.clientName = name;
            return this;
        }

        /** @param on whether to reconnect with a growing pause (default true) @return this */
        public Builder reconnect(boolean on) {
            this.reconnect = on;
            return this;
        }

        /** @param f told of every state change @return this */
        public Builder onState(Consumer<State> f) {
            this.onState = f;
            return this;
        }

        /** @param f told of refusals that belong to no publish or subscription @return this */
        public Builder onError(Consumer<EventsException> f) {
            this.onError = f;
            return this;
        }

        /** @return the client (not yet connected) */
        public EventsClient build() {
            return new EventsClient(this);
        }
    }

    /** A subscription: messages go to its listener until it is closed. */
    public final class Subscription implements AutoCloseable {
        private final String id;
        private final String pattern;
        private final boolean retained;
        private final Consumer<EventsMessage> listener;
        private final CompletableFuture<JsonNode> ready = new CompletableFuture<>();

        private Subscription(String id, String pattern, boolean retained, Consumer<EventsMessage> listener) {
            this.id = id;
            this.pattern = pattern;
            this.retained = retained;
            this.listener = listener;
        }

        /** @return completes with the server's subd frame, or fails with the refusal */
        public CompletableFuture<JsonNode> ready() {
            return ready;
        }

        /** @return the pattern */
        public String pattern() {
            return pattern;
        }

        @Override
        public void close() {
            if (subs.remove(id) != null && state == State.OPEN) {
                send(JSON.createObjectNode().put("t", "unsub").put("id", id));
            }
        }
    }

    /** @return completes with the welcome frame */
    public CompletableFuture<JsonNode> connect() {
        closing = false;
        noReconnect = false;
        open();
        return welcome;
    }

    private void open() {
        state(State.CONNECTING);
        if (welcome.isDone()) {
            welcome = new CompletableFuture<>();
        }
        WebSocket.Builder b = http.newWebSocketBuilder().subprotocols("events.v1").connectTimeout(Duration.ofSeconds(5));
        if (origin != null) {
            b.header("Origin", origin);
        }
        if (serviceKey != null) {
            b.header("Authorization", "Bearer " + serviceKey);
        }
        b.buildAsync(url, new Listener()).whenComplete((socket, err) -> {
            if (err != null) {
                state(State.CLOSED); // before the future: who sees the failure sees a closed client
                welcome.completeExceptionally(new EventsException("unreachable", String.valueOf(err.getMessage()), true));
                lost(1006);
                return;
            }
            ws = socket;
            sendChain = CompletableFuture.completedFuture(null);
            ObjectNode hello = JSON.createObjectNode().put("t", "hello").put("v", 1).put("client", clientName);
            if (session != null) {
                hello.put("session", session);
            }
            String t = serviceKey == null ? token.get() : null;
            if (t != null) {
                hello.put("token", t);
            }
            send(hello);
        });
    }

    /**
     * Subscribes; after a reconnect the subscription is renewed from where its stream was.
     * @param pattern a pattern beginning me. or group.<name>.
     * @param retained whether to get the retained values first
     * @param listener gets each message (on the client's receiving thread: keep it short)
     * @return the subscription
     */
    public Subscription subscribe(String pattern, boolean retained, Consumer<EventsMessage> listener) {
        Subscription s = new Subscription(Long.toString(subIds.incrementAndGet()), pattern, retained, listener);
        subs.put(s.id, s);
        if (state == State.OPEN) {
            sendSub(s, retained);
        }
        return s;
    }

    private void sendSub(Subscription s, boolean retained) {
        ObjectNode f = JSON.createObjectNode().put("t", "sub").put("id", s.id).put("topic", s.pattern);
        if (retained) {
            f.put("retained", true);
        }
        if (!positions.isEmpty()) {
            ObjectNode after = f.putObject("after");
            positions.forEach((stream, p) -> after.putObject(stream).put("epoch", epochs.get(stream)).put("seq", p[0]));
        }
        send(f);
    }

    /**
     * @param topic the topic
     * @param data any JSON-able value
     * @param key the key (the retained value per topic and key), or null
     * @param kind the kind, or null
     * @return completes when the server accepted it, or fails with its refusal (share.off, forbidden, limit.rate, ...)
     */
    public CompletableFuture<Void> publish(String topic, Object data, String key, String kind) {
        String id = "p-" + UUID.randomUUID();
        CompletableFuture<Void> f = new CompletableFuture<>();
        if (state != State.OPEN) {
            f.completeExceptionally(new EventsException("not.open", "the connection is not open", true));
            return f;
        }
        pending.put(id, f);
        ObjectNode p = JSON.createObjectNode().put("t", "pub").put("id", id).put("topic", topic).put("time", System.currentTimeMillis());
        p.set("data", JSON.valueToTree(data));
        if (key != null) {
            p.put("key", key);
        }
        if (kind != null) {
            p.put("kind", kind);
        }
        send(p);
        return f;
    }

    /** @param topic the topic @param data the data @return as {@link #publish(String, Object, String, String)} */
    public CompletableFuture<Void> publish(String topic, Object data) {
        return publish(topic, data, null, null);
    }

    /** Sends a fresh token from the token supplier (the server asks with auth need; this client answers on its own). */
    public void refreshToken() {
        String t = token.get();
        if (t != null && state == State.OPEN) {
            send(JSON.createObjectNode().put("t", "auth").put("token", t));
        }
    }

    /** @return the state */
    public State state() {
        return state;
    }

    @Override
    public void close() {
        closing = true;
        WebSocket w = ws;
        if (w != null && state != State.CLOSED) {
            send(JSON.createObjectNode().put("t", "bye"));
            sendChain.whenComplete((x, e) -> w.sendClose(WebSocket.NORMAL_CLOSURE, ""));
        }
        timer.shutdownNow();
        state(State.CLOSED);
    }

    private void send(ObjectNode frame) {
        String text = frame.toString();
        sendLock.lock();
        try {
            WebSocket w = ws;
            if (w == null) {
                return;
            }
            sendChain = sendChain.handle((x, e) -> null).thenCompose(x -> w.sendText(text, true));
        } finally {
            sendLock.unlock();
        }
    }

    private void state(State s) {
        if (state != s) {
            state = s;
            try {
                onState.accept(s);
            } catch (RuntimeException e) {
                // a listener's problem is not the connection's
            }
        }
    }

    private void lost(int code) {
        ws = null;
        boolean wasOpen = state == State.OPEN;
        state(State.CLOSED);
        pending.values().forEach(f -> f.completeExceptionally(new EventsException("closed", "the connection closed (" + code + ")", true)));
        pending.clear();
        if (!wasOpen && !welcome.isDone()) {
            welcome.completeExceptionally(new EventsException("closed", "the connection closed (" + code + ")", true));
        }
        if (closing || !reconnect || noReconnect || code == 4400 || code == 4403 || timer.isShutdown()) {
            return;
        }
        long pause = Math.min(30_000, 500L << Math.min(attempts++, 6));
        timer.schedule(this::open, pause, TimeUnit.MILLISECONDS);
    }

    private void handle(JsonNode f) {
        switch (f.path("t").asText()) {
            case "welcome" -> {
                attempts = 0;
                session = f.path("session").asText(null);
                state(State.OPEN);
                subs.values().forEach(s -> sendSub(s, s.retained));
                welcome.complete(f);
            }
            case "subd" -> {
                Subscription s = subs.get(f.path("id").asText());
                f.path("streams").fields().forEachRemaining(e -> {
                    String ep = e.getValue().path("epoch").asText(null);
                    if (ep != null && !ep.equals(epochs.put(e.getKey(), ep))) {
                        positions.put(e.getKey(), new long[] {e.getValue().path("seq").asLong()});
                    }
                });
                if (s != null) {
                    s.ready.complete(f);
                }
            }
            case "msg" -> {
                if (!f.path("retained").asBoolean(false)) {
                    String stream = f.path("stream").asText(null);
                    if (stream != null && f.has("seq")) {
                        positions.put(stream, new long[] {f.get("seq").asLong()});
                    }
                    if (seen.put(f.path("id").asText(), Boolean.TRUE) != null) {
                        return;
                    }
                }
                EventsMessage m = EventsMessage.of(f);
                for (Subscription s : subs.values()) {
                    if (matches(s.pattern, m.topic())) {
                        try {
                            s.listener.accept(m);
                        } catch (RuntimeException e) {
                            onError.accept(new EventsException("listener", String.valueOf(e.getMessage()), false));
                        }
                    }
                }
            }
            case "ok" -> {
                CompletableFuture<Void> p = pending.remove(f.path("id").asText());
                if (p != null) {
                    p.complete(null);
                }
            }
            case "err" -> {
                EventsException e = new EventsException(f.path("code").asText(), f.path("detail").asText(), f.path("retry").asBoolean(false));
                String id = f.path("id").asText(null);
                CompletableFuture<Void> p = id == null ? null : pending.remove(id);
                Subscription s = id == null ? null : subs.get(id);
                if (p != null) {
                    p.completeExceptionally(e);
                } else if (s != null && !s.ready.isDone()) {
                    subs.remove(id);
                    s.ready.completeExceptionally(e);
                } else {
                    onError.accept(e);
                }
            }
            case "auth" -> {
                if (f.path("need").asBoolean(false)) {
                    refreshToken();
                }
            }
            case "bye" -> {
                if (f.path("reconnect").isBoolean() && !f.get("reconnect").asBoolean()) {
                    noReconnect = true;
                }
                if (!welcome.isDone()) {
                    welcome.completeExceptionally(new EventsException(f.path("code").asText(), f.path("detail").asText(), false));
                }
            }
            default -> {
                // pong, gap, res: nothing to do for this client
            }
        }
    }

    /**
     * @param pattern a pattern ({@code *} one segment, {@code >} the rest)
     * @param topic a topic
     * @return whether it matches
     */
    static boolean matches(String pattern, String topic) {
        String[] p = pattern.split("\\.", -1);
        String[] t = topic.split("\\.", -1);
        for (int i = 0; i < p.length; i++) {
            if (">".equals(p[i])) {
                return i == p.length - 1 && t.length > i;
            }
            if (i >= t.length || (!"*".equals(p[i]) && !p[i].equals(t[i]))) {
                return false;
            }
        }
        return p.length == t.length;
    }

    private final class Listener implements WebSocket.Listener {
        private final StringBuilder buf = new StringBuilder();

        @Override
        public CompletionStage<?> onText(WebSocket w, CharSequence data, boolean last) {
            buf.append(data);
            if (last) {
                String text = buf.toString();
                buf.setLength(0);
                try {
                    JsonNode root = JSON.readTree(text);
                    if (root.isArray()) {
                        root.forEach(EventsClient.this::handle);
                    } else {
                        handle(root);
                    }
                } catch (Exception e) {
                    onError.accept(new EventsException("frame.invalid", "the server sent something that is not a frame", false));
                }
            }
            w.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket w, int code, String reason) {
            lost(code);
            return null;
        }

        @Override
        public void onError(WebSocket w, Throwable error) {
            lost(1006);
        }
    }

    /** @return the subscriptions (for tests and diagnostics) */
    List<String> patterns() {
        return subs.values().stream().map(s -> s.pattern).toList();
    }
}
