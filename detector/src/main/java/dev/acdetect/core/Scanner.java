package dev.acdetect.core;

/** A single detection module. Implementations must never throw for "expected" failures. */
public interface Scanner {
    String id();

    void scan(ScanContext ctx) throws Exception;
}
