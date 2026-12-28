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

/** A refusal or failure from Drishti Events, with the protocol's code (forbidden, share.off, limit.rate, ...) and words. */
public final class EventsException extends RuntimeException {

    private final String code;
    private final boolean retry;

    /**
     * @param code the code
     * @param detail words
     * @param retry whether trying again may help
     */
    public EventsException(String code, String detail, boolean retry) {
        super(code + ": " + detail);
        this.code = code;
        this.retry = retry;
    }

    /** @return the code */
    public String code() {
        return code;
    }

    /** @return whether trying again may help */
    public boolean retry() {
        return retry;
    }
}
