package dev.acdetect.forensics;

import dev.acdetect.core.Finding;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

/**
 * Windows Prefetch: one NAME.EXE-HASH.pf per executed program. Creation time ~ first run,
 * modification time ~ last run. Wiped / disabled prefetch is itself an anti-forensic indicator.
 * Reading C:\Windows\Prefetch requires administrator rights.
 */
public final class PrefetchScanner implements Scanner {
    private static final String M = "forensics.prefetch";

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) throws Exception {
        if (!ScanContext.isWindows()) { ctx.report().note(M, "Windows only - skipped."); return; }
        checkPrefetchEnabled(ctx);
        Path dir = Paths.get(System.getenv().getOrDefault("SystemRoot", "C:\\Windows"), "Prefetch");
        List<Path> pf = new ArrayList<>();
        try (Stream<Path> s = Files.list(dir)) {
            s.filter(p -> p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".pf")).forEach(pf::add);
        } catch (IOException e) {
            ctx.report().note(M, "Cannot read " + dir + " (run as administrator): " + e);
            return;
        }
        if (pf.size() < 20) {
            ctx.report().add(Severity.HIGH, M, "Prefetch folder is almost empty (" + pf.size() + " entries) - likely wiped", dir.toString());
        }
        Instant oldest = null;
        List<String> recentJava = new ArrayList<>(), recentOther = new ArrayList<>();
        for (Path p : pf) {
            String name = p.getFileName().toString();
            String exe = name.contains("-") ? name.substring(0, name.lastIndexOf('-')) : name;
            Instant first = Util.created(p), last = Util.modified(p);
            if (first != null && (oldest == null || first.isBefore(oldest))) oldest = first;
            String tool = ctx.rules().toolHit(exe);
            String kw = ctx.rules().keywordHit(exe);
            if (tool != null || kw != null) {
                ctx.report().add(Finding.at(ctx.inWindow(last) ? Severity.HIGH : Severity.MEDIUM, M,
                        "Injector / cheat / anti-forensic tool was executed (" + (tool != null ? tool : kw) + ")",
                        exe + "  first run ~" + first + ", last run ~" + last, last));
                continue;
            }
            if (!ctx.inWindow(last)) continue;
            String low = exe.toLowerCase(Locale.ROOT);
            if (low.equals("java.exe") || low.equals("javaw.exe")) recentJava.add(exe + "  last run " + last);
            else if (!low.startsWith("svchost") && !low.startsWith("backgroundtask") && !low.startsWith("runtimebroker")
                    && !low.startsWith("searchprotocol") && !low.startsWith("conhost") && !low.startsWith("dllhost")
                    && !low.startsWith("msedge") && !low.startsWith("chrome")) recentOther.add(last + "  " + exe);
        }
        if (oldest != null && ctx.inWindow(oldest) && pf.size() > 0) {
            ctx.report().add(Finding.at(Severity.HIGH, M, "Oldest prefetch entry is very recent - Prefetch was probably cleared",
                    "oldest entry created " + oldest, oldest));
        }
        if (!recentJava.isEmpty()) ctx.report().add(Severity.INFO, M,
                "Java runs in window (external Java-based injectors also show up as java/javaw)", Util.limit(recentJava, 20));
        if (!recentOther.isEmpty()) {
            recentOther.sort(null);
            ctx.report().add(Severity.INFO, M, "Programs executed in window (review for renamed injectors)", Util.limit(recentOther, 80));
        }
    }

    private void checkPrefetchEnabled(ScanContext ctx) {
        try {
            Util.Exec r = Util.run(15, "reg", "query",
                    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
                    "/v", "EnablePrefetcher");
            for (String l : r.lines()) {
                if (l.contains("EnablePrefetcher") && l.trim().endsWith("0x0")) {
                    ctx.report().add(Severity.HIGH, M, "Prefetch is DISABLED in the registry (EnablePrefetcher=0)", l.trim());
                }
            }
            Util.Exec sc = Util.run(15, "sc", "query", "SysMain");
            if (sc.lines().stream().anyMatch(l -> l.contains("STOPPED"))) {
                ctx.report().add(Severity.MEDIUM, M, "SysMain (Superfetch) service is stopped - prefetch is not being written", "sc query SysMain");
            }
        } catch (Exception e) {
            ctx.report().note(M, "Prefetch config check failed: " + e.getMessage());
        }
    }
}
