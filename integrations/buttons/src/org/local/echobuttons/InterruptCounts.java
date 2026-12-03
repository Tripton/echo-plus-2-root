// SPDX-License-Identifier: Apache-2.0
package org.local.echobuttons;

/** Reads one named line of /proc/interrupts. */
public final class InterruptCounts {
    private InterruptCounts() {}

    /**
     * The interrupt count of the line whose last field is exactly {@code name},
     * summed over every CPU column, or -1 when no such line exists. The number
     * of CPU columns changes as cores go on and offline, so the columns are
     * read up to the first field that is not a number.
     */
    public static long count(String text, String name) {
        int start = 0;
        while (start < text.length()) {
            int end = text.indexOf('\n', start);
            if (end < 0) end = text.length();
            String line = text.substring(start, end).trim();
            start = end + 1;
            String[] fields = line.split("\\s+");
            if (fields.length < 3 || !fields[fields.length - 1].equals(name)) continue;
            if (!fields[0].endsWith(":")) continue;
            long sum = 0;
            for (int i = 1; i < fields.length; i++) {
                String field = fields[i];
                if (field.isEmpty() || !isDigits(field)) break;
                sum += Long.parseLong(field);
            }
            return sum;
        }
        return -1;
    }

    private static boolean isDigits(String value) {
        if (value.length() > 18) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        return true;
    }
}
