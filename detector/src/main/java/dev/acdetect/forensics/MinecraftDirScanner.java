package dev.acdetect.forensics;

import dev.acdetect.core.Rules;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Inspects .minecraft-style game directories: mods, version jars, stray binaries,
 * and the logs folder (cheat mentions, dynamic-agent warnings, deleted rotated logs).
 */
public final class MinecraftDirScanner implements Scanner {
    private static final String M = "forensics.minecraft";
    private static final Pattern ROTATED = Pattern.compile("(\\d{4}-\\d{2}-\\d{2})-(\\d+)\\.log(\\.gz)?");
    private static final String[] LOG_MARKERS = {
            "a java agent has been loaded dynamically",
            "-javaagent", "agentmain", "instrumentation", "attach api", "self destruct", "selfdestruct"
    };

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) {
        if (ctx.minecraftDirs().isEmpty()) {
            ctx.report().note(M, "No Minecraft directory found (use --mc-dir <path>).");
            return;
        }
        for (Path dir : new java.util.ArrayList<>(ctx.minecraftDirs())) {
            if (!Files.isDirectory(dir)) { ctx.report().note(M, "Not a directory: " + dir); continue; }
            ctx.report().note(M, "Scanning " + dir);
            scanRoot(ctx, dir);
            scanJarsIn(ctx, dir.resolve("mods"), "mods", true);
            scanVersions(ctx, dir.resolve("versions"));
            scanLogs(ctx, dir.resolve("logs"));
        }
    }

    private void scanRoot(ScanContext ctx, Path dir) {
        try (Stream<Path> s = Files.list(dir)) {
            s.filter(Files::isRegularFile).forEach(p -> {
                String ext = Util.ext(p.getFileName().toString());
                String lowName = p.getFileName().toString().toLowerCase(java.util.Locale.ROOT);
                if (Set3.BIN.contains(ext) && (lowName.contains("launcher") || lowName.contains("tlauncher"))) {
                    ctx.report().add(Finding.at(Severity.INFO, M, "Launcher executable in the game folder", p.toString(), Util.touched(p)));
                } else if (Set3.BIN.contains(ext)) {
                    ctx.report().add(Finding.at(Severity.MEDIUM, M, "Executable/library file directly in the game folder",
                            p.toString(), Util.touched(p)));
                }
            });
        } catch (IOException ignored) { }
    }

    private static final class Finding {
        /** Jar-content findings describe current state: timestamp goes into the text, not the cutoff. */
        static dev.acdetect.core.Finding atFile(Severity s, String m, String title, String detail, Instant t) {
            return dev.acdetect.core.Finding.of(s, m, title, detail + (t != null ? "\n(file last changed " + t + ")" : ""));
        }
        static dev.acdetect.core.Finding at(Severity s, String m, String title, String detail, Instant t) {
            return dev.acdetect.core.Finding.at(s, m, title, detail, t);
        }
    }

    private static final class Set3 { static final java.util.Set<String> BIN = java.util.Set.of("dll", "exe", "jar", "class", "so", "dylib", "bat", "ps1"); }

    private void scanVersions(ScanContext ctx, Path versions) {
        if (!Files.isDirectory(versions)) return;
        try (Stream<Path> s = Files.list(versions)) {
            s.filter(Files::isDirectory).forEach(v -> scanJarsIn(ctx, v, "versions/" + v.getFileName(), false));
        } catch (IOException ignored) { }
    }

    private void scanJarsIn(ScanContext ctx, Path dir, String label, boolean isMods) {
        if (!Files.isDirectory(dir)) return;
        List<String> recent = new ArrayList<>();
        try (Stream<Path> s = Files.walk(dir, isMods ? 2 : 1)) {
            for (Path p : (Iterable<Path>) s::iterator) {
                if (!Files.isRegularFile(p)) continue;
                String name = p.getFileName().toString();
                String ext = Util.ext(name);
                Instant t = Util.touched(p);
                if (isMods && Set3.BIN.contains(ext) && !ext.equals("jar")) {
                    ctx.report().add(Finding.at(Severity.MEDIUM, M, "Non-jar binary inside mods folder", p.toString(), t));
                }
                if (!ext.equals("jar")) continue;
                if (ctx.inWindow(t)) recent.add(t + "  " + name);
                inspectJar(ctx, p, t, isMods);
            }
        } catch (IOException e) {
            ctx.report().note(M, "Cannot list " + dir + ": " + e.getMessage());
        }
        if (!recent.isEmpty()) ctx.report().add(Severity.LOW, M, "Jars added/changed in " + label + " within the time window",
                Util.limit(recent, 40));
    }

    private void inspectJar(ScanContext ctx, Path jar, Instant t, boolean isMod) {
        Rules rules = ctx.rules();
        String fileKw = rules.keywordHit(jar.getFileName().toString());
        if (fileKw != null) ctx.report().add(Finding.atFile(Severity.HIGH, M, "Jar name contains '" + fileKw + "'", jar.toString(), t));
        List<String> sigHits = new ArrayList<>(), kwHits = new ArrayList<>();
        boolean hasModMeta = false, hasMinecraft = false, hasAgentManifest = false;
        int classes = 0, rootObf = 0;
        try (ZipFile zf = new ZipFile(jar.toFile())) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (n.equals("fabric.mod.json") || n.equals("quilt.mod.json") || n.equals("META-INF/mods.toml")
                        || n.equals("META-INF/neoforge.mods.toml") || n.equals("mcmod.info")) hasModMeta = true;
                if (n.startsWith("net/minecraft/")) hasMinecraft = true;
                if (n.equals("META-INF/MANIFEST.MF")) {
                    try (InputStream in = zf.getInputStream(e)) {
                        String mf = new String(in.readNBytes(64 * 1024), StandardCharsets.UTF_8);
                        if (mf.contains("Agent-Class:") || mf.contains("Premain-Class:") || mf.contains("Launcher-Agent-Class:")) hasAgentManifest = true;
                    }
                }
                if (!n.endsWith(".class")) continue;
                classes++;
                String cls = n.substring(0, n.length() - 6);
                if (!cls.contains("/") && cls.length() <= 3) rootObf++;
                String sig = rules.signatureHit(cls);
                if (sig != null) { if (sigHits.size() < 20) sigHits.add(cls); continue; }
                if (cls.startsWith("net/minecraft/") || cls.startsWith("com/mojang/")) continue;
                String kw = rules.keywordHit(cls);
                if (kw != null && kwHits.size() < 20) kwHits.add(cls + " [" + kw + "]");
            }
        } catch (IOException e) {
            ctx.report().add(Finding.atFile(Severity.MEDIUM, M, "Unreadable / corrupted jar (could be encrypted or deliberately broken)",
                    jar + ": " + e.getMessage(), t));
            return;
        }
        if (!sigHits.isEmpty()) ctx.report().add(Finding.atFile(Severity.CRITICAL, M, "Known cheat client code inside jar",
                jar + "\n" + Util.limit(sigHits, 10), t));
        if (!kwHits.isEmpty()) ctx.report().add(Finding.atFile(Severity.HIGH, M, "Cheat-related class names inside jar",
                jar + "\n" + Util.limit(kwHits, 15), t));
        if (hasAgentManifest) ctx.report().add(Finding.atFile(isMod ? Severity.HIGH : Severity.MEDIUM, M,
                "Jar is a Java agent (manifest has Agent-Class / Premain-Class)", jar.toString(), t));
        if (isMod && !hasModMeta && classes > 0) ctx.report().add(Finding.atFile(Severity.MEDIUM, M,
                "Jar in mods has no mod metadata (not a real Fabric/Forge/Quilt mod)", jar + " (" + classes + " classes)", t));
        if (isMod && rootObf > 20) ctx.report().add(Finding.atFile(Severity.MEDIUM, M,
                "Heavily obfuscated jar (" + rootObf + " short root-level classes)", jar.toString(), t));
        if (!isMod && !hasMinecraft && classes > 0) ctx.report().add(Finding.atFile(Severity.MEDIUM, M,
                "Version folder jar does not contain Minecraft classes", jar.toString(), t));
    }

    private void scanLogs(ScanContext ctx, Path logs) {
        if (!Files.isDirectory(logs)) {
            ctx.report().add(Severity.MEDIUM, M, "logs folder is missing", logs.toString());
            return;
        }
        Map<String, TreeSet<Integer>> rotated = new TreeMap<>();
        List<Path> files = new ArrayList<>();
        try (Stream<Path> s = Files.list(logs)) {
            s.filter(Files::isRegularFile).forEach(p -> {
                files.add(p);
                Matcher m = ROTATED.matcher(p.getFileName().toString());
                if (m.matches()) rotated.computeIfAbsent(m.group(1), k -> new TreeSet<>()).add(Integer.parseInt(m.group(2)));
            });
        } catch (IOException e) { return; }
        // Rotated logs are numbered 1..N per day; a hole means a log was removed.
        rotated.forEach((day, nums) -> {
            List<String> missing = new ArrayList<>();
            for (int i = 1; i < nums.last(); i++) if (!nums.contains(i)) missing.add(day + "-" + i + ".log.gz");
            if (!missing.isEmpty()) ctx.report().add(Severity.MEDIUM, M, "Rotated game logs missing (deleted?)",
                    logs + "\n" + String.join("\n", missing));
        });
        if (files.stream().noneMatch(p -> p.getFileName().toString().equals("latest.log"))) {
            ctx.report().add(Severity.MEDIUM, M, "latest.log is missing", logs.toString());
        }
        for (Path p : files) {
            Instant t = Util.modified(p);
            if (!ctx.inWindow(t) && !p.getFileName().toString().equals("latest.log")) continue;
            String n = p.getFileName().toString();
            if (!(n.endsWith(".log") || n.endsWith(".log.gz") || n.endsWith(".txt"))) continue;
            grepLog(ctx, p, t);
        }
    }

    private void grepLog(ScanContext ctx, Path p, Instant t) {
        List<String> hits = new ArrayList<>();
        try (InputStream raw = Files.newInputStream(p);
             InputStream in = p.toString().endsWith(".gz") ? new GZIPInputStream(raw) : raw;
             BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            int no = 0;
            while ((line = br.readLine()) != null) {
                no++;
                String low = line.toLowerCase(Locale.ROOT);
                if (low.contains("[chat]")) continue; // player chat is not evidence
                for (String m : LOG_MARKERS) {
                    if (low.contains(m)) { hits.add(no + ": " + line.strip()); break; }
                }
                // Mod list / mixin config lines with cheat-like names
                if ((low.contains("mixin") || low.contains("\t- ") || low.contains("mod ")) && ctx.rules().keywordHit(line) != null) {
                    hits.add(no + ": " + line.strip());
                }
                if (hits.size() > 50) break;
            }
        } catch (IOException e) {
            ctx.report().add(Finding.at(Severity.LOW, M, "Log unreadable (truncated / corrupted?)", p + ": " + e.getMessage(), t));
            return;
        }
        if (!hits.isEmpty()) ctx.report().add(Finding.at(Severity.HIGH, M, "Suspicious lines in game log", p + "\n" + Util.limit(hits, 25), t));
    }
}
