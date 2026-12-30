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

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collection;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Mints a ticket for a signed-in person on behalf of an application (its back end holds the application key). The ticket goes to the
 * person's browser, which signs in with it; it is never put in an address.
 */
public final class EventsTickets {

    private static final ObjectMapper JSON = new ObjectMapper();
    private final URI base;
    private final String appKey;
    private final HttpClient http;

    /** A ticket. @param token the token @param expiresAt ms */
    public record Ticket(String token, long expiresAt) {
    }

    /**
     * @param base the server's public address, for example https://events.example.org (the ticket address is base + /api/v1/tickets)
     * @param appKey the application key (read it from the environment; never log it)
     */
    public EventsTickets(URI base, String appKey) {
        this.base = base;
        this.appKey = appKey;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    }

    /**
     * @param user the person's id in the application's realm
     * @param roles roles
     * @param groups groups
     * @return the ticket
     * @throws EventsException when refused or unreachable (within 2 s)
     */
    public Ticket mint(String user, Collection<String> roles, Collection<String> groups) {
        ObjectNode body = JSON.createObjectNode().put("user", user);
        roles.forEach(body.putArray("roles")::add);
        groups.forEach(body.putArray("groups")::add);
        return post(body);
    }

    /**
     * A ticket for the person of an identity token (the server takes the person, roles and groups from the token; groups not on the
     * application's list are dropped). The only way for an application configured with {@code require-id-token}.
     * @param idToken the person's ID token from the identity provider
     * @return the ticket
     * @throws EventsException when refused or unreachable (within 2 s)
     */
    public Ticket mintForIdToken(String idToken) {
        return post(JSON.createObjectNode().put("idToken", idToken));
    }

    private Ticket post(ObjectNode body) {
        String path = base.getPath() == null || base.getPath().isEmpty() ? "" : base.getPath().replaceAll("/$", "");
        HttpRequest r = HttpRequest.newBuilder(base.resolve(path + "/api/v1/tickets")).timeout(Duration.ofSeconds(2))
                .header("Authorization", "Bearer " + appKey).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString())).build();
        try {
            HttpResponse<String> res = http.send(r, HttpResponse.BodyHandlers.ofString());
            int status = res.statusCode();
            if (status != 200) {
                String why = "refused (" + status + ")";
                try {
                    why = JSON.readTree(res.body()).path("error").asText(why);
                } catch (IOException notJson) {
                    // a proxy's own error page: the status says it
                }
                throw new EventsException("ticket", why, status >= 500 || status == 429);
            }
            JsonNode n = JSON.readTree(res.body());
            return new Ticket(n.path("token").asText(), n.path("expiresAt").asLong());
        } catch (IOException e) {
            throw new EventsException("unreachable", "the events server cannot be reached: " + e.getMessage(), true);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new EventsException("interrupted", "interrupted", true);
        }
    }

    /**
     * Whether the Events server answers, for an operator's health page: {@code connected} when its public {@code /health} says UP,
     * otherwise {@code unreachable} with the reason in words. Never throws; answers within about two seconds.
     * @param state connected or unreachable
     * @param words what was found, for people
     */
    public record Health(String state, String words) {
    }

    /** @return the Events server's health as this client sees it (asks its public /health, two seconds at most) */
    public Health health() {
        String path = base.getPath() == null || base.getPath().isEmpty() ? "" : base.getPath().replaceAll("/$", "");
        HttpRequest r = HttpRequest.newBuilder(base.resolve(path + "/health")).timeout(Duration.ofSeconds(2)).GET().build();
        try {
            HttpResponse<String> res = http.send(r, HttpResponse.BodyHandlers.ofString());
            String status = res.statusCode() == 200 ? JSON.readTree(res.body()).path("status").asText("?") : "HTTP " + res.statusCode();
            return "UP".equals(status) ? new Health("connected", "the events server answers (UP)")
                    : new Health("unreachable", "the events server answers " + status);
        } catch (IOException e) {
            return new Health("unreachable", "the events server cannot be reached: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Health("unreachable", "interrupted");
        }
    }

    /** @return a ticket for a person with no roles or groups */
    Ticket mint(String user) {
        return mint(user, List.of(), List.of());
    }
}
