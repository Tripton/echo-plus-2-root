// SPDX-License-Identifier: Apache-2.0
package org.local.echobuttons;

/** The volume after one press. */
public final class VolumeStep {
    private VolumeStep() {}

    /** {@code current} moved by {@code step} percent in {@code direction} (+1 or -1), kept in 0..100. */
    public static int next(int current, int direction, int step) {
        int value = current + direction * step;
        return Math.max(0, Math.min(100, value));
    }
}
