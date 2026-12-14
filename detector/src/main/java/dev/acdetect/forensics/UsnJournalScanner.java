package dev.acdetect.forensics;

import dev.acdetect.core.Finding;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.chrono.IsoChronology;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.FormatStyle;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * NTFS USN change journal ("fsutil usn readjournal C: csv"). It records every create / rename / delete
 * on the volume, so a cheat that deletes itself still leaves "File delete" records with its file name.
 * Requires administrator rights. The journal can be large - it is streamed and filtered.
 */
public final class UsnJournalScanner implements Scanner {
    private static final String M = "forensics.usn";
    private static final long REASON_FILE_CREATE = 0x100, REASON_FILE_DELETE = 0x200,
            REASON_RENAME_OLD = 0x1000, REASON_RENAME_NEW = 0x2000;
    private static final Set<String> EXT = Set.of("jar", "dll", "exe", "class", "pf", "log", "gz", "bat", "ps1", "vbs", "sys");

    private final List<DateTimeFormatter> formats = new ArrayList<>();

    public UsnJournalScanner() {
        String local = DateTimeFormatterBuilder.getLocalizedDateTimePattern(FormatStyle.SHORT, FormatStyle.MEDIUM,
                IsoChronology.INSTANCE, Locale.getDefault());
        for (String p : new String[]{local, "M/d/yyyy h:mm:ss a", "M/d/yyyy H:mm:ss", "d.M.yyyy H:mm:ss", "dd.MM.yyyy HH:mm:ss",
                "yyyy-MM-dd HH:mm:ss", "d/M/yyyy H:mm:ss", "dd/MM/yyyy HH:mm:ss"}) {
            try { formats.add(DateTimeFormatter.ofPattern(p, Locale.getDefault())); } catch (IllegalArgumentException ignored) { }
            try { formats.add(DateTimeFormatter.ofPattern(p, Locale.US)); } catch (IllegalArgumentException ignored) { }
        }
    }

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) throws Exception {
        if (!ScanContext.isWindows()) { ctx.report().note(M, "Windows only - skipped."); return; }
        String drive = System.getenv().getOrDefault("SystemDrive", "C:");
        Util.Exec q = Util.run(30, "fsutil", "usn", "queryjournal", drive);
        if (q.exit() != 0) {
            String out = String.join(" ", q.lines());
            if (out.toLowerCase(Locale.ROOT).contains("not active") || out.contains("0x8007049d") || out.toLowerCase(Locale.ROOT).contains("nie jest aktywny")) {
                ctx.report().add(Severity.HIGH, M, "USN journal is NOT active on " + drive + " (deleted with fsutil usn deletejournal?)", out);
            } else {
                ctx.report().note(M, "fsutil usn queryjournal failed (run as administrator): " + out);
            }
            return;
        }
        if (!ctx.deepUsn()) {
            ctx.report().note(M, "Journal is active. Full journal read skipped - add --usn to read it (can take a few minutes).");
            return;
        }
        readJournal(ctx, drive);
    }

    private void readJournal(ScanContext ctx, String drive) throws Exception {
        Map<String, Integer> col = new HashMap<>();
        Instant[] oldest = {null};
        long[] lines = {0};
        Map<String, List<String>> buckets = new LinkedHashMap<>();
        int exit = Util.stream(900, line -> {
            if (line.isBlank()) return;
            List<String> f = csv(line);
            if (col.isEmpty()) {
                if (f.size() > 4 && f.get(0).toLowerCase(Locale.ROOT).contains("usn")) {
                    for (int i = 0; i < f.size(); i++) col.put(f.get(i).toLowerCase(Locale.ROOT).strip(), i);
                }
                return;
            }
            lines[0]++;
            String name = get(f, col, "file name", 1);
            String reasonRaw = get(f, col, "reason", 3);
            Instant ts = parseTime(get(f, col, "time stamp", 4));
            if (ts != null && (oldest[0] == null || ts.isBefore(oldest[0]))) oldest[0] = ts;
            if (name == null || reasonRaw == null) return;
            if (ts != null && !ctx.inWindow(ts)) return;
            long reason = parseReason(reasonRaw);
            boolean delete = (reason & REASON_FILE_DELETE) != 0;
            boolean renamed = (reason & (REASON_RENAME_OLD | REASON_RENAME_NEW)) != 0;
            boolean created = (reason & REASON_FILE_CREATE) != 0;
            String ext = Util.ext(name);
            String lowName = name.toLowerCase(Locale.ROOT);
            String kw = ctx.rules().keywordHit(name);
            dev.acdetect.core.Rules.ToolHit th = ext.equals("exe") || ext.equals("pf") ? ctx.rules().classifyTool(name) : null;
            String tool = th != null && th.kind() != dev.acdetect.core.Rules.ToolKind.ALLOWED
                    && th.kind() != dev.acdetect.core.Rules.ToolKind.DUAL_USE ? th.fragment() : null;
            String when = ts == null ? "?" : ts.toString();
            if (delete && ext.equals("pf")) add(buckets, "CRITICAL|Prefetch files deleted (anti-forensics)", when + "  " + name);
            else if (delete && (kw != null || tool != null)) add(buckets, "CRITICAL|Cheat/injector-named file deleted", when + "  " + name);
            else if (delete && (lowName.equals("latest.log") || lowName.matches("\\d{4}-\\d{2}-\\d{2}-\\d+\\.log\\.gz")))
                add(buckets, "HIGH|Minecraft log file deleted", when + "  " + name);
            else if (delete && (ext.equals("jar") || ext.equals("dll") || ext.equals("exe") || ext.equals("class")))
                add(buckets, "MEDIUM|Executable code deleted in window (jar/dll/exe/class)", when + "  " + name);
            else if ((created || renamed) && (kw != null || tool != null))
                add(buckets, "HIGH|Cheat/injector-named file created or renamed", when + "  " + name + "  [" + reasonRaw.strip() + "]");
            else if (renamed && EXT.contains(ext) && (ext.equals("jar") || ext.equals("dll") || ext.equals("exe")))
                add(buckets, "LOW|Executable code renamed in window", when + "  " + name);
        }, "fsutil", "usn", "readjournal", drive, "csv");
        if (exit == -1) ctx.report().note(M, "Journal read timed out after 15 min - results are partial.");
        ctx.report().note(M, "Read " + lines[0] + " journal records, oldest " + oldest[0]);
        if (col.isEmpty()) {
            ctx.report().note(M, "Unexpected fsutil output (no CSV header) - journal not parsed.");
            return;
        }
        if (oldest[0] != null && ctx.inWindow(oldest[0])) {
            ctx.report().add(Finding.at(Severity.HIGH, M,
                    "USN journal only goes back to " + oldest[0] + " - it was recently deleted/recreated or flooded",
                    "Normal journals cover days or weeks of activity.", oldest[0]));
        }
        buckets.forEach((key, items) -> {
            String[] k = key.split("\\|", 2);
            ctx.report().add(Severity.valueOf(k[0]), M, k[1] + " (" + items.size() + ")", Util.limit(items, 40));
        });
    }

    private static void add(Map<String, List<String>> b, String key, String v) {
        List<String> l = b.computeIfAbsent(key, k -> new ArrayList<>());
        if (l.size() < 500) l.add(v);
    }

    private static String get(List<String> f, Map<String, Integer> col, String name, int fallback) {
        Integer i = col.getOrDefault(name, fallback);
        return i < f.size() ? f.get(i) : null;
    }

    static long parseReason(String r) {
        String s = r.strip();
        int colon = s.indexOf(':');
        if (colon > 0) s = s.substring(0, colon);
        s = s.replace("0x", "").replace("0X", "").strip();
        try { return Long.parseLong(s, 16); } catch (NumberFormatException e) {
            String low = r.toLowerCase(Locale.ROOT);
            long v = 0;
            if (low.contains("delete")) v |= REASON_FILE_DELETE;
            if (low.contains("rename")) v |= REASON_RENAME_NEW;
            if (low.contains("create")) v |= REASON_FILE_CREATE;
            return v;
        }
    }

    Instant parseTime(String s) {
        if (s == null || s.isBlank()) return null;
        String t = s.strip();
        for (DateTimeFormatter f : formats) {
            try { return LocalDateTime.parse(t, f).atZone(ZoneId.systemDefault()).toInstant(); }
            catch (Exception ignored) { }
        }
        return null;
    }

    /** Minimal CSV splitter supporting quoted fields. */
    static List<String> csv(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                if (q && i + 1 < line.length() && line.charAt(i + 1) == '"') { cur.append('"'); i++; }
                else q = !q;
            } else if (c == ',' && !q) { out.add(cur.toString()); cur.setLength(0); }
            else cur.append(c);
        }
        out.add(cur.toString());
        return out;
    }
}
