package dev.acdetect.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

public final class Util {
    private Util() {}

    /** Result of an external command. */
    public record Exec(int exit, List<String> lines) {}

    /** Runs a command, collecting stdout+stderr lines (bounded by timeout). */
    public static Exec run(long timeoutSec, String... cmd) throws IOException, InterruptedException {
        List<String> lines = new ArrayList<>();
        int exit = stream(timeoutSec, lines::add, cmd);
        return new Exec(exit, lines);
    }

    /** Runs a command and streams each output line to the consumer. Returns exit code (-1 on timeout). */
    public static int stream(long timeoutSec, Consumer<String> sink, String... cmd)
            throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
        Process p = pb.start();
        p.getOutputStream().close();
        Thread reader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), consoleCharset()))) {
                String l;
                while ((l = br.readLine()) != null) sink.accept(l);
            } catch (IOException ignored) {
                // process killed
            }
        }, "acdetect-exec-reader");
        reader.setDaemon(true);
        reader.start();
        if (!p.waitFor(timeoutSec, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            reader.join(2000);
            return -1;
        }
        reader.join(5000);
        return p.exitValue();
    }

    private static Charset consoleCharset() {
        String enc = System.getProperty("sun.stdout.encoding", System.getProperty("native.encoding"));
        try { return enc != null ? Charset.forName(enc) : Charset.defaultCharset(); }
        catch (Exception e) { return Charset.defaultCharset(); }
    }

    /** Windows FILETIME (100ns ticks since 1601-01-01) to Instant. */
    public static Instant fromFileTime(long ft) {
        long epochDiff = 116444736000000000L;
        long t = ft - epochDiff;
        return Instant.ofEpochSecond(Math.floorDiv(t, 10_000_000L), Math.floorMod(t, 10_000_000L) * 100);
    }

    public static Instant modified(Path p) {
        try { return Files.getLastModifiedTime(p).toInstant(); } catch (IOException e) { return null; }
    }

    public static Instant created(Path p) {
        try { return Files.readAttributes(p, BasicFileAttributes.class).creationTime().toInstant(); }
        catch (IOException e) { return null; }
    }

    /** Later of creation / modification time (a copied file keeps its old mtime but gets a fresh ctime). */
    public static Instant touched(Path p) {
        Instant m = modified(p), c = created(p);
        if (m == null) return c;
        if (c == null) return m;
        return m.isAfter(c) ? m : c;
    }

    private static final java.util.List<java.time.format.DateTimeFormatter> LOCAL_FORMATS = new ArrayList<>();
    static {
        String local = java.time.format.DateTimeFormatterBuilder.getLocalizedDateTimePattern(
                java.time.format.FormatStyle.SHORT, java.time.format.FormatStyle.MEDIUM,
                java.time.chrono.IsoChronology.INSTANCE, java.util.Locale.getDefault());
        for (String p : new String[]{local, "dd.MM.yyyy HH:mm:ss", "d.M.yyyy H:mm:ss", "M/d/yyyy h:mm:ss a", "M/d/yyyy H:mm:ss",
                "yyyy-MM-dd HH:mm:ss", "dd/MM/yyyy HH:mm:ss", "d/M/yyyy H:mm:ss", "dd-MM-yyyy HH:mm:ss"}) {
            for (java.util.Locale l : new java.util.Locale[]{java.util.Locale.getDefault(), java.util.Locale.US}) {
                try { LOCAL_FORMATS.add(java.time.format.DateTimeFormatter.ofPattern(p, l)); } catch (IllegalArgumentException ignored) { }
            }
        }
    }

    /** Parses a local date-time as printed by Windows tools (fsutil, NirSoft) in the system locale. */
    public static Instant parseLocalTime(String s) {
        if (s == null || s.isBlank()) return null;
        String t = s.strip();
        for (java.time.format.DateTimeFormatter f : LOCAL_FORMATS) {
            try { return java.time.LocalDateTime.parse(t, f).atZone(java.time.ZoneId.systemDefault()).toInstant(); }
            catch (Exception ignored) { }
        }
        return null;
    }

    /** Minimal CSV splitter supporting quoted fields. */
    public static List<String> csv(String line) {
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

    public static String ext(String name) {
        int i = name.lastIndexOf('.');
        return i < 0 ? "" : name.substring(i + 1).toLowerCase(java.util.Locale.ROOT);
    }

    public static boolean isAdminOnWindows() {
        if (!ScanContext.isWindows()) return false;
        try { return run(10, "net", "session").exit() == 0; } catch (Exception e) { return false; }
    }

    public static String limit(List<String> items, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size() && i < max; i++) sb.append(i == 0 ? "" : "\n").append(items.get(i));
        if (items.size() > max) sb.append("\n... (+").append(items.size() - max).append(" more)");
        return sb.toString();
    }
}
