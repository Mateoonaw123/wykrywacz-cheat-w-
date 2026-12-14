package dev.acdetect.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** Thread-safe collection of findings plus text / JSON rendering. */
public final class Report {
    private static final DateTimeFormatter TS =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final List<Finding> findings = Collections.synchronizedList(new ArrayList<>());
    private final List<String> notes = Collections.synchronizedList(new ArrayList<>());
    private final Instant started = Instant.now();

    private volatile Instant cutoff;
    private volatile String firstMemoryHit;

    /** First cheat string found in process memory (pid, string, address) - shown in the screenshare verdict. */
    public void memoryHit(String text) { if (firstMemoryHit == null) firstMemoryHit = text; }

    /** Polish screenshare verdict block, e.g. for a server brand like "BellHub". */
    public String renderVerdictPl(String brand) {
        Severity w = worst();
        String verdict = switch (w) {
            case CRITICAL -> "WYKRYTO CHEATY";
            case HIGH -> "PODEJRZANE";
            default -> "CZYSTO";
        };
        String line = "=".repeat(60);
        StringBuilder sb = new StringBuilder("\n").append(line).append('\n');
        sb.append("  Sprawdzanie ").append(brand).append(" - WERDYKT: ").append(verdict).append('\n');
        if (firstMemoryHit != null) sb.append("  Pierwsze trafienie w pamieci: ").append(firstMemoryHit).append('\n');
        List<Finding> list = sorted();
        int shown = 0;
        for (Finding f : list) {
            if (!f.severity().atLeast(Severity.HIGH) || shown >= 5) continue;
            String first = f.detail() == null ? "" : f.detail().split("\n")[0];
            sb.append("  - [").append(f.severity()).append("] ").append(f.title());
            if (!first.isBlank()) sb.append(": ").append(first.length() > 110 ? first.substring(0, 110) + "..." : first);
            sb.append('\n');
            shown++;
        }
        long med = list.stream().filter(f -> f.severity() == Severity.MEDIUM).count();
        if (w.compareTo(Severity.HIGH) < 0 && med > 0) sb.append("  (").append(med).append(" uwag MEDIUM do recznego przejrzenia - nie wplywaja na werdykt)\n");
        sb.append(line).append('\n');
        return sb.toString();
    }

    /** In game-session mode: findings with a timestamp before this instant are dropped. */
    public void setCutoff(Instant cutoff) { this.cutoff = cutoff; }

    public void add(Finding f) {
        Instant c = cutoff;
        if (c != null && f.when() != null && f.when().isBefore(c)) return;
        findings.add(f);
    }

    public void add(Severity s, String module, String title, String detail) {
        add(Finding.of(s, module, title, detail));
    }

    /** Non-finding diagnostic: a scanner was skipped, needs admin, etc. */
    public void note(String module, String text) { notes.add("[" + module + "] " + text); }

    public List<Finding> sorted() {
        List<Finding> copy;
        synchronized (findings) { copy = new ArrayList<>(findings); }
        copy.sort(Comparator.comparing(Finding::severity).reversed()
                .thenComparing(Finding::module)
                .thenComparing(Finding::title));
        return copy;
    }

    public Severity worst() {
        return sorted().stream().map(Finding::severity).findFirst().orElse(Severity.INFO);
    }

    public String renderText(Severity min) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== MC Inject Detector report (").append(TS.format(started)).append(") ===\n\n");
        List<Finding> list = sorted();
        int shown = 0;
        Severity current = null;
        for (Finding f : list) {
            if (!f.severity().atLeast(min)) continue;
            if (f.severity() != current) {
                current = f.severity();
                sb.append("\n## ").append(current).append('\n');
            }
            sb.append(" - [").append(f.module()).append("] ").append(f.title());
            if (f.when() != null) sb.append("  @ ").append(TS.format(f.when()));
            sb.append('\n');
            if (f.detail() != null && !f.detail().isBlank()) {
                for (String line : f.detail().split("\n")) sb.append("      ").append(line).append('\n');
            }
            shown++;
        }
        if (shown == 0) sb.append("No findings at or above ").append(min).append(".\n");
        List<String> n;
        synchronized (notes) { n = new ArrayList<>(notes); }
        if (!n.isEmpty()) {
            sb.append("\n## Scanner notes\n");
            n.forEach(s -> sb.append(" * ").append(s).append('\n'));
        }
        long hi = list.stream().filter(f -> f.severity().atLeast(Severity.HIGH)).count();
        long med = list.stream().filter(f -> f.severity() == Severity.MEDIUM).count();
        sb.append("\nSummary: ").append(list.size()).append(" findings, ")
          .append(hi).append(" HIGH/CRITICAL, ").append(med).append(" MEDIUM. Verdict: ")
          .append(verdict()).append('\n');
        return sb.toString();
    }

    public String verdict() {
        return switch (worst()) {
            case CRITICAL, HIGH -> "SUSPICIOUS - manual review required";
            case MEDIUM -> "NEEDS REVIEW";
            default -> "NO STRONG INDICATORS";
        };
    }

    public void writeJson(Path out) throws IOException {
        StringBuilder sb = new StringBuilder("{\n  \"generated\": \"").append(started).append("\",\n");
        sb.append("  \"verdict\": ").append(q(verdict())).append(",\n  \"findings\": [\n");
        List<Finding> list = sorted();
        for (int i = 0; i < list.size(); i++) {
            Finding f = list.get(i);
            sb.append("    {\"severity\": ").append(q(f.severity().name()))
              .append(", \"module\": ").append(q(f.module()))
              .append(", \"title\": ").append(q(f.title()))
              .append(", \"detail\": ").append(q(f.detail()))
              .append(", \"when\": ").append(f.when() == null ? "null" : q(f.when().toString()))
              .append('}').append(i + 1 < list.size() ? "," : "").append('\n');
        }
        sb.append("  ],\n  \"notes\": [");
        List<String> n;
        synchronized (notes) { n = new ArrayList<>(notes); }
        for (int i = 0; i < n.size(); i++) sb.append(i == 0 ? "\n    " : ",\n    ").append(q(n.get(i)));
        sb.append(n.isEmpty() ? "]\n}\n" : "\n  ]\n}\n");
        Files.writeString(out, sb.toString(), StandardCharsets.UTF_8);
    }

    private static String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
                }
            }
        }
        return b.append('"').toString();
    }
}
