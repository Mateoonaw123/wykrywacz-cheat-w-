package dev.acdetect.forensics;

import dev.acdetect.core.Finding;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.io.IOException;
import java.nio.file.FileVisitOption;
import java.nio.file.FileVisitResult;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Looks for recently dropped executables / jars / DLLs in temp folders (injectors usually unpack there),
 * and for JVM side effects: hsperfdata files of short-lived JVMs and leftover .attach_pid files.
 */
public final class TempScanner implements Scanner {
    private static final String M = "forensics.temp";
    private static final Set<String> EXT = Set.of("jar", "dll", "exe", "class", "so", "dylib", "bat", "ps1", "vbs", "zip");

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) throws IOException {
        Set<Path> dirs = new LinkedHashSet<>();
        dirs.add(Paths.get(System.getProperty("java.io.tmpdir")));
        String env = System.getenv("TEMP");
        if (env != null) dirs.add(Paths.get(env));
        if (ScanContext.isWindows()) {
            dirs.add(Paths.get("C:\\Windows\\Temp"));
            String local = System.getenv("LOCALAPPDATA");
            if (local != null) dirs.add(Paths.get(local, "Temp"));
        } else {
            dirs.add(Paths.get("/tmp"));
            dirs.add(Paths.get("/var/tmp"));
        }
        Set<Path> seen = new HashSet<>();
        for (Path d : dirs) {
            Path real;
            try { real = d.toRealPath(); } catch (IOException e) { continue; }
            if (!seen.add(real)) continue;
            scanDir(ctx, real);
            scanJvmArtifacts(ctx, real);
        }
    }

    private void scanDir(ScanContext ctx, Path dir) {
        List<String> recent = new ArrayList<>();
        try {
            Files.walkFileTree(dir, EnumSet.noneOf(FileVisitOption.class), 4, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path p, BasicFileAttributes attrs) {
                    if (attrs.isRegularFile()) inspect(ctx, p, recent);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path p, IOException e) {
                    return FileVisitResult.CONTINUE; // locked / access denied: skip, keep walking
                }
            });
        } catch (IOException e) {
            ctx.report().note(M, "Cannot fully read " + dir + ": " + e.getMessage());
        }
        if (!recent.isEmpty()) {
            recent.sort(null);
            ctx.report().add(Severity.LOW, M, "Executables / archives / classes written to temp in the time window",
                    dir + "\n" + Util.limit(recent, 40));
        }
    }

    private void inspect(ScanContext ctx, Path p, List<String> recent) {
        String name = p.getFileName().toString();
        String ext = Util.ext(name);
        Instant t = Util.touched(p);
        String low = p.toString().toLowerCase(Locale.ROOT);
        String kw = ctx.rules().keywordHit(name);
        String sig = ctx.rules().signatureHit(p.toString());
        if (kw != null || sig != null) {
            ctx.report().add(Finding.at(Severity.HIGH, M, "Suspicious file in temp (" + (sig != null ? sig : kw) + ")", p.toString(), t));
            return;
        }
        if (!EXT.contains(ext) || !ctx.inWindow(t)) return;
        if (low.contains("jnativehook")) {
            ctx.report().add(Finding.at(Severity.INFO, M,
                    "JNativeHook library unpacked recently (global input hook used by autoclickers - allowed by default)", p.toString(), t));
        } else if (ctx.rules().isTrustedNative(low) || low.contains("lwjgl") || low.contains("jna") || low.contains("netty") || low.contains("sqlite")
                || low.contains("hsperfdata") || low.contains("\\microsoft") || low.contains("nvidia") || low.contains("mozilla")
                || low.contains("chrome") || low.contains("discord") || low.contains("acdetect")) {
            // benign, frequently extracted natives
        } else {
            recent.add(t + "  " + p);
        }
    }

    /** hsperfdata_<user>/<pid> files exist for every running HotSpot JVM. */
    private void scanJvmArtifacts(ScanContext ctx, Path dir) {
        try (Stream<Path> s = Files.list(dir)) {
            s.forEach(p -> {
                String n = p.getFileName().toString();
                if (n.startsWith("hsperfdata_") && Files.isDirectory(p)) {
                    try (Stream<Path> pids = Files.list(p)) {
                        pids.forEach(f -> {
                            long pid;
                            try { pid = Long.parseLong(f.getFileName().toString()); } catch (NumberFormatException e) { return; }
                            if (ProcessHandle.of(pid).isEmpty()) {
                                ctx.report().add(Finding.at(Severity.INFO, M,
                                        "Stale JVM perf-data file (a JVM that has exited without cleanup)", f.toString(), Util.modified(f)));
                            }
                        });
                    } catch (IOException ignored) { }
                } else if (n.startsWith(".attach_pid")) {
                    ctx.report().add(Finding.at(Severity.MEDIUM, M,
                            "Attach API trigger file - some tool attached to JVM " + n.substring(".attach_pid".length()),
                            p.toString(), Util.modified(p)));
                }
            });
        } catch (IOException ignored) { }
    }
}
