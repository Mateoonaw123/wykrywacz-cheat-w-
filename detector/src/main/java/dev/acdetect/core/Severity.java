package dev.acdetect.core;

/** Severity of a single finding. Ordered from least to most serious. */
public enum Severity {
    INFO, LOW, MEDIUM, HIGH, CRITICAL;

    public boolean atLeast(Severity other) {
        return compareTo(other) >= 0;
    }
}
