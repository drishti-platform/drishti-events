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
package com.ash.drishtiplatform.events.health;

/**
 * One component's health: a status, words, and when it was checked.
 * @param status UP, DEGRADED or DOWN
 * @param words what a reader needs to know
 * @param checkedAt ms
 */
public record Health(Status status, String words, long checkedAt) {

    /** The three states. */
    public enum Status { UP, DEGRADED, DOWN }

    /** @param words words @param at ms @return UP */
    public static Health up(String words, long at) {
        return new Health(Status.UP, words, at);
    }

    /** @param words words @param at ms @return DEGRADED */
    public static Health degraded(String words, long at) {
        return new Health(Status.DEGRADED, words, at);
    }

    /** @param words words @param at ms @return DOWN */
    public static Health down(String words, long at) {
        return new Health(Status.DOWN, words, at);
    }
}
