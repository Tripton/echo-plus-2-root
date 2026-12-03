#!/bin/sh
# Plain-Java tests for the buttons plugin's volume path. Needs a JDK only.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac --release 8 -d "$out" \
    "$here"/src/org/local/echobuttons/InterruptCounts.java \
    "$here"/src/org/local/echobuttons/PressTracker.java \
    "$here"/src/org/local/echobuttons/VolumeStep.java \
    "$here"/tests/VolumeKeysTest.java
java -ea -cp "$out" VolumeKeysTest
