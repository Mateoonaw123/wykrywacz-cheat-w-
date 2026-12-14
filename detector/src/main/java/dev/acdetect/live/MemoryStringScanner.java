package dev.acdetect.live;

import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Searches process memory for known cheat strings - the automated version of System Informer's
 * Memory -> Strings search. Windows only; uses an embedded PowerShell/C# helper (ReadProcessMemory, read-only).
 */
public final class MemoryStringScanner implements Scanner {
    private static final String M = "live.memory";
    private static final int MIN_LEN = 6;

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) throws Exception {
        if (!ScanContext.isWindows()) { ctx.report().note(M, "Windows only - skipped."); return; }
        List<String> patterns = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        for (String s : ctx.memoryStrings()) {
            if (s.length() < MIN_LEN) skipped.add(s); else if (!patterns.contains(s)) patterns.add(s);
        }
        if (!skipped.isEmpty()) ctx.report().note(M, "Skipped strings shorter than " + MIN_LEN + " characters: " + String.join("  ", skipped));
        Set<Long> pids = new LinkedHashSet<>(ctx.gamePids());
        pids.addAll(ctx.memoryPids());
        if (patterns.isEmpty() || pids.isEmpty()) {
            ctx.report().note(M, pids.isEmpty() ? "No game process to search." : "No memory strings configured.");
            return;
        }
        Path script = Files.createTempFile("acdetect-memscan-", ".ps1");
        Path pat = Files.createTempFile("acdetect-strings-", ".txt");
        try {
            try (InputStream in = MemoryStringScanner.class.getResourceAsStream("/dev/acdetect/memscan.ps1")) {
                Files.write(script, in.readAllBytes());
            }
            Files.write(pat, patterns, StandardCharsets.UTF_8);
            StringBuilder pidArg = new StringBuilder();
            for (Long p : pids) pidArg.append(pidArg.length() == 0 ? "" : ",").append(p);
            Map<Long, List<String>> hits = new LinkedHashMap<>();
            List<String> errors = new ArrayList<>();
            int exit = Util.stream(1200, line -> {
                String[] f = line.split("\t");
                if (f.length >= 5 && f[0].equals("HIT")) {
                    int idx = Integer.parseInt(f[4].trim());
                    hits.computeIfAbsent(Long.parseLong(f[1]), k -> new ArrayList<>())
                        .add("\"" + patterns.get(idx) + "\"  (" + f[2] + " at " + f[3] + ")");
                    ctx.report().memoryHit("pid " + f[1] + ", \"" + patterns.get(idx) + "\" pod adresem " + f[3] + " (" + f[2] + ")");
                } else if (f.length >= 3 && f[0].equals("SCANNED")) {
                    ctx.report().note(M, "pid " + f[1] + ": searched " + (Long.parseLong(f[2].trim()) >> 20) + " MB of memory for " + patterns.size() + " strings");
                } else if (f[0].equals("ERROR")) {
                    errors.add(line);
                } else if (!line.isBlank()) {
                    errors.add(line);
                }
            }, "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script.toString(),
                    "-Pids", pidArg.toString(), "-PatternsFile", pat.toString());
            if (exit == -1) ctx.report().note(M, "Memory scan timed out - results are partial.");
            if (!errors.isEmpty()) ctx.report().note(M, "Memory scan problems (run as administrator): " + Util.limit(errors, 5));
            hits.forEach((pid, list) -> ctx.report().add(
                    ctx.gamePids().contains(pid) ? Severity.CRITICAL : Severity.HIGH, M,
                    "Cheat signature strings found in process memory (" + list.size() + " of " + patterns.size() + ")",
                    "pid " + pid + " " + ProcessHandle.of(pid).flatMap(h -> h.info().command()).orElse("") + "\n" + Util.limit(list, 30)));
        } finally {
            Files.deleteIfExists(script);
            Files.deleteIfExists(pat);
        }
    }

    /** Loads the bundled list plus user files. "## " lines are comments; everything else is taken verbatim. */
    public static List<String> load(List<Path> extra) throws java.io.IOException {
        List<String> out = new ArrayList<>();
        try (InputStream in = MemoryStringScanner.class.getResourceAsStream("/dev/acdetect/memory-strings.txt")) {
            if (in != null) addLines(new String(in.readAllBytes(), StandardCharsets.UTF_8), out);
        }
        for (Path p : extra) addLines(Files.readString(p, StandardCharsets.UTF_8), out);
        return out;
    }

    private static void addLines(String text, List<String> out) {
        for (String l : text.split("\\R")) {
            String s = l.replace("﻿", "");
            if (s.isEmpty() || s.startsWith("## ") || s.equals("##")) continue;
            out.add(s);
        }
    }
}
