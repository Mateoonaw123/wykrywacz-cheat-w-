package dev.acdetect.core;

import java.time.Instant;

/**
 * One piece of evidence produced by a scanner.
 *
 * @param severity how strongly it indicates an injected / removed cheat
 * @param module   the scanner that produced it (e.g. "live.jvm-args")
 * @param title    short human readable summary
 * @param detail   evidence (path, class name, raw line ...)
 * @param when     timestamp of the underlying event, if known (may be null)
 */
public record Finding(Severity severity, String module, String title, String detail, Instant when) {

    public static Finding of(Severity s, String module, String title, String detail) {
        return new Finding(s, module, title, detail, null);
    }

    public static Finding at(Severity s, String module, String title, String detail, Instant when) {
        return new Finding(s, module, title, detail, when);
    }
}
