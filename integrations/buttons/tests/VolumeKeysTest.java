// SPDX-License-Identifier: Apache-2.0
import org.local.echobuttons.InterruptCounts;
import org.local.echobuttons.PressTracker;
import org.local.echobuttons.VolumeStep;

/** Plain-Java checks for the /proc/interrupts volume path. Run with java -ea. */
public final class VolumeKeysTest {
    // Captured from a Plus 2: four CPU columns with every core online.
    static final String FOUR_CPUS =
            "           CPU0       CPU1       CPU2       CPU3       \n"
          + " 35:          6          0          0          0  mtk-eint   7 Edge      volumeup\n"
          + " 40:          4          1          0          0  mtk-eint  12 Edge      volumedown\n"
          + " 70:          0          0          0          0  mtk-eint  42 Edge      action\n"
          + "136:          2          0          0          0  mtk-eint 108 Edge      gpio-privacy\n";
    // The same file with a core offline: one column fewer.
    static final String THREE_CPUS =
            "           CPU0       CPU1       CPU2       \n"
          + " 35:          8          0          0  mtk-eint   7 Edge      volumeup\n"
          + " 40:          4          1          0  mtk-eint  12 Edge      volumedown\n";

    public static void main(String[] args) {
        countsSumEveryCpuColumn();
        countsSurviveFewerColumns();
        missingLineIsMinusOne();
        nameMustMatchWholeLastField();
        firstReadingOnlySetsBaseline();
        pressCountsOnTheDownEdge();
        fullPressBetweenPollsStillCounts();
        twoPressesBetweenPollsCountTwice();
        releaseIsNotAPress();
        holdRepeatsAfterDelay();
        fallingCountResetsWithoutPress();
        heldAtStartIsNotAPress();
        stepClampsToRange();
        System.out.println("VolumeKeysTest OK");
    }

    static void countsSumEveryCpuColumn() {
        assert InterruptCounts.count(FOUR_CPUS, "volumeup") == 6;
        assert InterruptCounts.count(FOUR_CPUS, "volumedown") == 5;
        assert InterruptCounts.count(FOUR_CPUS, "gpio-privacy") == 2;
    }

    static void countsSurviveFewerColumns() {
        assert InterruptCounts.count(THREE_CPUS, "volumeup") == 8;
        assert InterruptCounts.count(THREE_CPUS, "volumedown") == 5;
    }

    static void missingLineIsMinusOne() {
        assert InterruptCounts.count(THREE_CPUS, "action") == -1;
        assert InterruptCounts.count("", "volumeup") == -1;
    }

    static void nameMustMatchWholeLastField() {
        assert InterruptCounts.count(FOUR_CPUS, "up") == -1;
        assert InterruptCounts.count(FOUR_CPUS, "volume") == -1;
    }

    static PressTracker tracker() { return new PressTracker(500, 200); }

    static void firstReadingOnlySetsBaseline() {
        PressTracker t = tracker();
        assert t.feed(6, 0) == 0;
    }

    static void pressCountsOnTheDownEdge() {
        PressTracker t = tracker();
        t.feed(6, 0);
        assert t.feed(7, 50) == 1;
    }

    static void fullPressBetweenPollsStillCounts() {
        PressTracker t = tracker();
        t.feed(6, 0);
        assert t.feed(8, 50) == 1;
    }

    static void twoPressesBetweenPollsCountTwice() {
        PressTracker t = tracker();
        t.feed(0, 0);
        assert t.feed(4, 50) == 2;
    }

    static void releaseIsNotAPress() {
        PressTracker t = tracker();
        t.feed(0, 0);
        assert t.feed(1, 50) == 1;
        assert t.feed(2, 100) == 0;
        assert t.feed(2, 2000) == 0;
    }

    static void holdRepeatsAfterDelay() {
        PressTracker t = tracker();
        t.feed(0, 0);
        assert t.feed(1, 100) == 1;      // down
        assert t.feed(1, 400) == 0;      // held, still inside the 500 ms delay
        assert t.feed(1, 600) == 1;      // first repeat at 100 + 500
        assert t.feed(1, 700) == 0;      // next repeat due at 800
        assert t.feed(1, 820) == 1;
        assert t.feed(2, 900) == 0;      // released
        assert t.feed(2, 2000) == 0;
    }

    static void fallingCountResetsWithoutPress() {
        PressTracker t = tracker();
        t.feed(10, 0);
        assert t.feed(4, 50) == 0;       // a core went offline with counts on it
        assert t.feed(5, 100) == 1;      // and presses still register afterwards
    }

    static void heldAtStartIsNotAPress() {
        PressTracker t = tracker();
        assert t.feed(3, 0) == 0;
        assert t.feed(3, 5000) == 0;     // no repeat for a hold we never saw start
        assert t.feed(4, 5100) == 0;
        assert t.feed(5, 5200) == 1;
    }

    static void stepClampsToRange() {
        assert VolumeStep.next(50, 1, 10) == 60;
        assert VolumeStep.next(50, -1, 10) == 40;
        assert VolumeStep.next(95, 1, 10) == 100;
        assert VolumeStep.next(3, -1, 10) == 0;
        assert VolumeStep.next(100, 1, 10) == 100;
    }
}
