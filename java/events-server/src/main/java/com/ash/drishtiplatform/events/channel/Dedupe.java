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
package com.ash.drishtiplatform.events.channel;

import java.util.concurrent.ConcurrentHashMap;

/** Publish ids seen within a window: a publish seen again is acknowledged and not published twice. */
public final class Dedupe {

    private final ConcurrentHashMap<String, Long> seen = new ConcurrentHashMap<>();

    /**
     * @param key the channel and the publish id
     * @param now ms
     * @return true the first time
     */
    public boolean first(String key, long now) {
        return seen.putIfAbsent(key, now) == null;
    }

    /**
     * Forgets ids older than the window.
     * @param oldest ms; ids seen before are forgotten
     */
    public void forgetBefore(long oldest) {
        seen.values().removeIf(at -> at < oldest);
    }

    /** @return ids remembered */
    public int size() {
        return seen.size();
    }
}
