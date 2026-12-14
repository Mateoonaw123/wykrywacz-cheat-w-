package dev.acdetect.core;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/** Options shared by all scanners. */
public record ScanContext(
        Report report,
        Rules rules,
        Duration window,
        List<Path> minecraftDirs,
        Long targetPid,
        boolean deepUsn,
        boolean verbose) {

    public Instant since() { return Instant.now().minus(window); }

    public boolean inWindow(Instant t) { return t != null && t.isAfter(since()); }

    public static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }
}
