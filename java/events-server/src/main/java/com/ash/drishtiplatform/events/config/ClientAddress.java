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

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * What a trusted proxy says about a request: the client's address, for the wrong-key counts and the audit trail, and whether the client
 * came over TLS. By default the address is the TCP peer and no header is read. Only when the peer is listed in {@code drishti.events.trusted-proxies} is {@code X-Forwarded-For} read, from the right: each
 * listed address is one more proxy; the first address not listed is the client. Anything a client wrote further left is never reached.
 */
public final class ClientAddress {

    private record Network(byte[] base, int prefix) {
        boolean holds(byte[] a) {
            if (a.length != base.length) {
                return false;
            }
            for (int bit = 0; bit < prefix; bit++) {
                int mask = 0x80 >>> (bit % 8);
                if ((a[bit / 8] & mask) != (base[bit / 8] & mask)) {
                    return false;
                }
            }
            return true;
        }
    }

    private final List<Network> trusted = new ArrayList<>();

    /**
     * @param proxies IP addresses or CIDR ranges ({@code 10.0.0.5}, {@code 10.1.0.0/16}, {@code fd00::/8}); empty: no proxy is trusted
     * @throws IllegalStateException for an entry that is not an address or a range, or a range that holds every address
     */
    public ClientAddress(List<String> proxies) {
        for (String entry : proxies == null ? List.<String>of() : proxies) {
            String e = entry.trim();
            if (e.isEmpty()) {
                continue;
            }
            int slash = e.indexOf('/');
            InetAddress a = literal(slash < 0 ? e : e.substring(0, slash));
            int bits = a == null ? 0 : a.getAddress().length * 8;
            int prefix = bits;
            if (a != null && slash >= 0) {
                String p = e.substring(slash + 1);
                prefix = p.matches("\\d{1,3}") ? Integer.parseInt(p) : -1;
            }
            if (a == null || prefix < 1 || prefix > bits) {
                throw new IllegalStateException("drishti.events.trusted-proxies: '" + entry + "' is not an IP address or a CIDR range "
                        + "(host names and /0 are not accepted)");
            }
            trusted.add(new Network(a.getAddress(), prefix));
        }
    }

    /**
     * @param peer the TCP peer of the request
     * @param forwardedFor the values of every {@code X-Forwarded-For} header line, in the order received
     * @return the client's address: the peer, unless the peer is a trusted proxy
     */
    public String resolve(String peer, List<String> forwardedFor) {
        if (!trusts(literal(peer))) {
            return peer;
        }
        String client = peer;
        String[] hops = String.join(",", forwardedFor).split(",", -1);
        for (int i = hops.length - 1; i >= 0; i--) {
            InetAddress hop = literal(withoutPort(hops[i].trim()));
            if (hop == null) {
                return client; // not an address: the nearest hop that is known
            }
            client = hop.getHostAddress();
            if (!trusts(hop)) {
                return client;
            }
        }
        return client;
    }

    /**
     * @param peer the TCP peer of the request
     * @param forwardedProto the values of every {@code X-Forwarded-Proto} header line, in the order received
     * @return true only when the peer is a trusted proxy and the last value, the one that proxy wrote, is {@code https}
     */
    public boolean forwardedHttps(String peer, List<String> forwardedProto) {
        if (!trusts(literal(peer))) {
            return false;
        }
        String[] values = String.join(",", forwardedProto).split(",", -1);
        return "https".equalsIgnoreCase(values[values.length - 1].trim());
    }

    private boolean trusts(InetAddress a) {
        if (a == null) {
            return false;
        }
        byte[] b = a.getAddress();
        return trusted.stream().anyMatch(n -> n.holds(b));
    }

    private static String withoutPort(String hop) {
        if (hop.startsWith("[")) {
            int end = hop.indexOf(']');
            return end < 0 ? hop : hop.substring(1, end);
        }
        int colon = hop.indexOf(':');
        return colon >= 0 && colon == hop.lastIndexOf(':') ? hop.substring(0, colon) : hop;
    }

    /** An IP literal (never a name lookup), or null. An IPv4 address needs all four parts. */
    private static InetAddress literal(String text) {
        if (text == null) {
            return null;
        }
        String t = text.startsWith("[") && text.endsWith("]") ? text.substring(1, text.length() - 1) : text;
        int zone = t.indexOf('%');
        t = zone < 0 ? t : t.substring(0, zone);
        if (t.indexOf(':') < 0 && !t.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            return null;
        }
        try {
            return InetAddress.ofLiteral(t);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
