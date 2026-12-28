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
package com.ash.drishtiplatform.events.security;

/** A token or key was refused; the detail is words safe to show and log (never the token). */
public final class AuthException extends Exception {

    private final String code;

    /**
     * @param code a protocol code (auth.required, auth.expired, forbidden)
     * @param detail words
     */
    public AuthException(String code, String detail) {
        super(detail);
        this.code = code;
    }

    /** @return the code */
    public String code() {
        return code;
    }
}
