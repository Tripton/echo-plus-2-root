// SPDX-License-Identifier: Apache-2.0
package org.local.echobuttons;

/**
 * Turns an edge-triggered interrupt counter into button presses.
 *
 * The Plus 2's gpio-keys lines count both edges, so the count is even at rest
 * and odd while the button is held. Every step to an odd count is a press,
 * however many of them happened between two readings. A count that stays odd
 * repeats after {@code holdDelayMs}, then every {@code repeatMs}. A count that
 * falls (a CPU going offline takes its column away) only resets the baseline.
 */
public final class PressTracker {
    private final long holdDelayMs;
    private final long repeatMs;
    private long last = -1;
    private boolean holding;
    private long nextRepeat;

    public PressTracker(long holdDelayMs, long repeatMs) {
        this.holdDelayMs = holdDelayMs;
        this.repeatMs = repeatMs;
    }

    /** Presses since the previous reading. */
    public int feed(long count, long nowMs) {
        if (count < 0) return 0;
        if (last < 0 || count < last) {
            last = count;
            holding = false;
            return 0;
        }
        // Odd values in (last, count]: one per press edge.
        long downs = (count + 1) / 2 - (last + 1) / 2;
        last = count;
        boolean held = (count & 1) == 1;
        if (downs > 0) {
            holding = held;
            nextRepeat = nowMs + holdDelayMs;
            return (int) Math.min(downs, Integer.MAX_VALUE);
        }
        if (!held) {
            holding = false;
            return 0;
        }
        if (holding && nowMs >= nextRepeat) {
            nextRepeat += repeatMs;
            if (nextRepeat <= nowMs) nextRepeat = nowMs + repeatMs;
            return 1;
        }
        return 0;
    }
}
