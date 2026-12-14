package dev.acdetect.core;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * Options shared by all scanners.
 *
 * @param since         start of the time window ("recent" activity). In game-session mode this is the start
 *                      time of the running Minecraft JVM.
 * @param strictWindow  drop every timestamped finding older than {@code since} (game-session mode)
 * @param memoryStrings strings searched in process memory (System Informer "Strings" equivalent)
 * @param memoryPids    extra processes whose memory is searched (the game JVMs are always included)
 * @param lastActivityView path to NirSoft LastActivityView.exe, or null to look in the default places
 */
public record ScanContext(
        Report report,
        Rules rules,
        Instant since,
        boolean strictWindow,
        List<Path> minecraftDirs,
        List<Long> gamePids,
        Long targetPid,
        boolean deepUsn,
        boolean verbose,
        List<String> memoryStrings,
        List<Long> memoryPids,
        Path lastActivityView) {

    public boolean inWindow(Instant t) { return t != null && !t.isBefore(since); }

    public static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }
}
