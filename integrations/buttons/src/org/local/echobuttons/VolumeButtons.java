// SPDX-License-Identifier: Apache-2.0
package org.local.echobuttons;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import me.jxl.kiosk.plugins.PluginHost;

/**
 * The Plus 2's volume buttons without root.
 *
 * Fire OS drops VOLUME_UP and VOLUME_DOWN before any app sees them, and an
 * app cannot open /dev/input. The gpio-keys interrupt counters in
 * /proc/interrupts are world-readable, though, and count both edges of every
 * press. This polls them and steps Kiosk Satellite's master volume, so the
 * change also reaches the voice LED plugin through device.volume.
 */
final class VolumeButtons {
    interface Listener { void changed(String status); }

    private static final String INTERRUPTS = "/proc/interrupts";
    private static final long POLL_MS = 60;

    private final PluginHost host;
    private final Listener listener;
    private final PressTracker up = new PressTracker(500, 200);
    private final PressTracker down = new PressTracker(500, 200);
    private volatile boolean running;
    private volatile int step = 10;
    private Thread poller;
    private int level = -1;
    private int presses;

    VolumeButtons(PluginHost host, Listener listener) {
        this.host = host;
        this.listener = listener;
    }

    void setStep(int percent) { step = Math.max(1, Math.min(50, percent)); }

    synchronized void start() {
        running = true;
        refresh();
        poller = new Thread(this::poll, "echo-plus2-volume-buttons");
        poller.setDaemon(true);
        poller.start();
    }

    void stop() {
        running = false;
        if (poller != null) poller.interrupt();
    }

    /** Re-read the master volume, after device.volume or at start. */
    void refresh() {
        host.executeCommand("getVolume", Collections.<String, Object>emptyMap(), (ok, data, error) -> {
            if (ok && data instanceof Number) {
                synchronized (VolumeButtons.this) { level = ((Number) data).intValue(); }
            }
        });
    }

    private void poll() {
        byte[] buffer = new byte[8192];
        while (running) {
            try {
                String text = read(buffer);
                long now = System.nanoTime() / 1_000_000L;
                int raise = up.feed(InterruptCounts.count(text, "volumeup"), now);
                int lower = down.feed(InterruptCounts.count(text, "volumedown"), now);
                if (raise + lower > 0) press(raise - lower);
            } catch (IOException error) {
                listener.changed("volume read error: " + error.getClass().getSimpleName());
            }
            try {
                Thread.sleep(POLL_MS);
            } catch (InterruptedException stop) {
                return;
            }
        }
    }

    private synchronized void press(int direction) {
        if (direction == 0 || level < 0) {
            if (level < 0) refresh();
            return;
        }
        int sign = direction > 0 ? 1 : -1;
        int target = level;
        for (int i = 0; i < Math.abs(direction); i++) target = VolumeStep.next(target, sign, step);
        level = target;
        presses++;
        Map<String, Object> arguments = new HashMap<>();
        arguments.put("percent", String.valueOf(target));
        final int sent = target;
        host.executeCommand("setVolume", arguments, (ok, data, error) -> {
            listener.changed(ok ? "volume " + sent + "% (" + presses + " presses)"
                    : "setVolume failed: " + error);
            if (!ok) refresh();
        });
    }

    private static String read(byte[] buffer) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(buffer.length);
        try (FileInputStream input = new FileInputStream(INTERRUPTS)) {
            int n;
            while ((n = input.read(buffer)) > 0) out.write(buffer, 0, n);
        }
        return out.toString("US-ASCII");
    }
}
