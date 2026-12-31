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

import java.util.HashMap;
import java.util.Map;

import com.ash.drishtiplatform.events.security.KeyAttempts;

/**
 * The connection counts behind the caps, each changed atomically with its check: connections not signed in yet (server-wide), signed-in
 * connections (server-wide) and signed-in connections per person. A connection holds at most one pending and one signed-in place and
 * gives each back once.
 */
public final class ConnectionCounts {

    private final int maxPending;
    private final int maxPendingPerAddress;
    private final int maxPendingPerGroup;
    private final int maxSigned;
    private final int maxPerPerson;
    private int pending;
    private int signed;
    private final Map<String, Integer> perPerson = new HashMap<>();
    private final Map<String, Integer> pendingPerAddress = new HashMap<>();
    private final Map<String, Integer> pendingPerGroup = new HashMap<>();       // IPv6 /48s

    /**
     * @param maxPending connections not signed in yet
     * @param maxPendingPerAddress of those, the share of one client address (an IPv6 /64); one IPv6 /48 holds at most twice this, and at
     *        most half of maxPending, but never less than one address
     * @param maxSigned signed-in connections
     * @param maxPerPerson signed-in connections of one person
     */
    public ConnectionCounts(int maxPending, int maxPendingPerAddress, int maxSigned, int maxPerPerson) {
        this.maxPending = maxPending;
        this.maxPendingPerAddress = maxPendingPerAddress;
        this.maxPendingPerGroup = (int) Math.max(maxPendingPerAddress, Math.min(2L * maxPendingPerAddress, maxPending / 2));
        this.maxSigned = maxSigned;
        this.maxPerPerson = maxPerPerson;
    }

    /**
     * @param address the client's address
     * @return whether a place for a connection not signed in yet was taken
     */
    public synchronized boolean tryPending(String address) {
        String from = KeyAttempts.key(address);
        String group = KeyAttempts.group(from);
        if (pending >= maxPending || pendingPerAddress.getOrDefault(from, 0) >= maxPendingPerAddress
                || group != null && pendingPerGroup.getOrDefault(group, 0) >= maxPendingPerGroup) {
            return false;
        }
        pending++;
        pendingPerAddress.merge(from, 1, Integer::sum);
        if (group != null) {
            pendingPerGroup.merge(group, 1, Integer::sum);
        }
        return true;
    }

    /** @param address the client's address: gives a pending place back */
    public synchronized void releasePending(String address) {
        pending = Math.max(0, pending - 1);
        String from = KeyAttempts.key(address);
        pendingPerAddress.computeIfPresent(from, (k, n) -> n <= 1 ? null : n - 1);
        String group = KeyAttempts.group(from);
        if (group != null) {
            pendingPerGroup.computeIfPresent(group, (k, n) -> n <= 1 ? null : n - 1);
        }
    }

    /**
     * @param personKey the person, or null for a service
     * @return null when a signed-in place was taken, else "server" or "person" (which cap is full)
     */
    public synchronized String trySigned(String personKey) {
        if (signed >= maxSigned) {
            return "server";
        }
        if (personKey != null && perPerson.getOrDefault(personKey, 0) >= maxPerPerson) {
            return "person";
        }
        signed++;
        if (personKey != null) {
            perPerson.merge(personKey, 1, Integer::sum);
        }
        return null;
    }

    /** @param personKey the person, or null for a service: gives a signed-in place back */
    public synchronized void releaseSigned(String personKey) {
        signed = Math.max(0, signed - 1);
        if (personKey != null) {
            perPerson.computeIfPresent(personKey, (k, n) -> n <= 1 ? null : n - 1);
        }
    }

    /** @return connections not signed in yet */
    public synchronized int pending() {
        return pending;
    }

    /** @return signed-in connections */
    public synchronized int signed() {
        return signed;
    }
}
