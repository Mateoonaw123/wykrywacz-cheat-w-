package dev.acdetect.testagent;

/** Tiny class that only exists so the detector can find it in memory. */
public final class Marker {
    private static volatile int touched;

    private Marker() {}

    public static void touch() { touched++; }
}
