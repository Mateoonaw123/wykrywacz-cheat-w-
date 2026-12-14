package dev.acdetect.forensics;

import dev.acdetect.core.Finding;
import dev.acdetect.core.Rules;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * NirSoft LastActivityView: merges Prefetch, UserAssist, MUICache, ShellBags, Jump Lists, event log and more
 * into one timeline ("Run .EXE file", "Open file or folder", "Software crash" ...). Exported with
 * {@code LastActivityView.exe /scomma file.csv} and filtered to the scan window.
 */
public final class LastActivityViewScanner implements Scanner {
    private static final String M = "forensics.lastactivity";
    private static final Set<String> CODE_EXT = Set.of("jar", "dll", "exe", "class", "bat", "ps1", "vbs", "zip", "rar", "7z");

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) throws Exception {
        if (!ScanContext.isWindows()) { ctx.report().note(M, "Windows only - skipped."); return; }
        Path exe = locate(ctx);
        if (exe == null) {
            ctx.report().note(M, "LastActivityView.exe not found - pass --lav <path> or use scan.ps1, which downloads it.");
            return;
        }
        Path csv = Files.createTempFile("acdetect-lav-", ".csv");
        try {
            Util.Exec r = Util.run(180, exe.toString(), "/scomma", csv.toString());
            if (Files.size(csv) == 0) {
                ctx.report().note(M, "LastActivityView produced no output (exit " + r.exit() + ").");
                return;
            }
            parse(ctx, csv);
        } finally {
            Files.deleteIfExists(csv);
        }
    }

    private static Path locate(ScanContext ctx) {
        List<Path> c = new ArrayList<>();
        if (ctx.lastActivityView() != null) c.add(ctx.lastActivityView());
        String local = System.getenv("LOCALAPPDATA");
        if (local != null) {
            c.add(Paths.get(local, "acdetect", "lav", "LastActivityView.exe"));
            c.add(Paths.get(local, "acdetect", "LastActivityView.exe"));
        }
        c.add(Paths.get("LastActivityView.exe"));
        for (Path p : c) if (Files.isRegularFile(p)) return p;
        return null;
    }

    private void parse(ScanContext ctx, Path csv) throws IOException {
        Rules rules = ctx.rules();
        List<String> runs = new ArrayList<>(), opened = new ArrayList<>(), crashes = new ArrayList<>();
        Map<String, Integer> col = new HashMap<>();
        int rows = 0;
        try (BufferedReader br = new BufferedReader(new InputStreamReader(open(csv), charsetOf(csv)))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.isBlank()) continue;
                List<String> f = Util.csv(line.replace("﻿", ""));
                if (col.isEmpty() && looksLikeHeader(f)) {
                    for (int i = 0; i < f.size(); i++) col.put(f.get(i).toLowerCase(Locale.ROOT).strip(), i);
                    continue;
                }
                rows++;
                Instant t = Util.parseLocalTime(get(f, col, "action time", 0));
                if (t == null || !ctx.inWindow(t)) continue;
                String action = nz(get(f, col, "description", 1));
                String file = nz(get(f, col, "filename", 2));
                String path = nz(get(f, col, "full path", 3));
                String shown = t + "  " + action + "  " + (path.isEmpty() ? file : path);
                String target = file.isEmpty() ? path : file;
                if (Rules.isOwnArtifact(target) || Rules.isOwnArtifact(path)) continue;
                String tExt = Util.ext(target);
                // Tool names only count for things that run (exe/dll/bat...), not for an opened zip or folder.
                Rules.ToolHit hit = Set.of("exe", "dll", "bat", "ps1", "jar", "pf").contains(tExt) ? rules.classifyTool(target) : null;
                String sig = rules.signatureHit(path);
                if (sig != null) {
                    ctx.report().add(Finding.at(Severity.CRITICAL, M, "Known cheat client path in activity history", shown, t));
                } else if (hit != null && hit.kind() != Rules.ToolKind.ALLOWED) {
                    ctx.report().add(Finding.at(Rules.toolSeverity(hit, true), M, Rules.toolLabel(hit) + " in activity history", shown, t));
                } else if (hit != null) {
                    ctx.report().add(Finding.at(Severity.INFO, M, Rules.toolLabel(hit) + " in activity history", shown, t));
                } else {
                    String low = action.toLowerCase(Locale.ROOT);
                    String ext = Util.ext(file.isEmpty() ? path : file);
                    if (low.contains("crash")) crashes.add(shown);
                    else if (low.contains("run") || low.contains("uruchom")) runs.add(shown);
                    else if (CODE_EXT.contains(ext)) opened.add(shown);
                }
            }
        }
        ctx.report().note(M, "LastActivityView: " + rows + " records read.");
        if (rows > 0 && col.isEmpty()) ctx.report().note(M, "No CSV header recognised - assumed column order Action Time, Description, Filename, Full Path.");
        if (!opened.isEmpty()) ctx.report().add(Severity.LOW, M, "Executable code / archives opened during the session", Util.limit(opened, 40));
        if (!crashes.isEmpty()) ctx.report().add(Severity.LOW, M, "Software crashes during the session", Util.limit(crashes, 20));
        if (!runs.isEmpty()) ctx.report().add(Severity.INFO, M, "Programs run during the session", Util.limit(runs, 80));
    }

    private static boolean looksLikeHeader(List<String> f) {
        return f.size() > 3 && f.get(0).toLowerCase(Locale.ROOT).contains("time") && Util.parseLocalTime(f.get(0)) == null;
    }

    private static InputStream open(Path p) throws IOException { return Files.newInputStream(p); }

    /** NirSoft writes UTF-16LE with BOM when the "Unicode" option is set, ANSI otherwise. */
    private static Charset charsetOf(Path p) throws IOException {
        byte[] head = new byte[2];
        try (InputStream in = Files.newInputStream(p)) { if (in.read(head) < 2) return StandardCharsets.UTF_8; }
        if ((head[0] & 0xFF) == 0xFF && (head[1] & 0xFF) == 0xFE) return StandardCharsets.UTF_16LE;
        if ((head[0] & 0xFF) == 0xEF) return StandardCharsets.UTF_8;
        String enc = System.getProperty("native.encoding");
        try { return enc != null ? Charset.forName(enc) : Charset.defaultCharset(); } catch (Exception e) { return Charset.defaultCharset(); }
    }

    private static String get(List<String> f, Map<String, Integer> col, String name, int fallback) {
        Integer i = col.getOrDefault(name, fallback);
        return i < f.size() ? f.get(i) : null;
    }

    private static String nz(String s) { return s == null ? "" : s.strip(); }
}
