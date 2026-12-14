package dev.acdetect.forensics;

import dev.acdetect.core.Finding;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Parses $Recycle.Bin\<SID>\$I* metadata files: original path + deletion time of every file in the bin.
 * Also reports a recycle bin that was emptied inside the time window.
 */
public final class RecycleBinScanner implements Scanner {
    private static final String M = "forensics.recyclebin";
    private static final Set<String> EXT = Set.of("jar", "dll", "exe", "class", "zip", "rar", "7z", "bat", "ps1");

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) {
        if (!ScanContext.isWindows()) { ctx.report().note(M, "Windows only - skipped."); return; }
        for (File root : File.listRoots()) {
            Path bin = root.toPath().resolve("$Recycle.Bin");
            if (!Files.isDirectory(bin)) continue;
            try (Stream<Path> sids = Files.list(bin)) {
                for (Path sid : (Iterable<Path>) sids::iterator) {
                    if (!Files.isDirectory(sid)) continue;
                    scanSid(ctx, sid);
                }
            } catch (IOException e) {
                ctx.report().note(M, "Cannot read " + bin + ": " + e.getMessage());
            }
        }
    }

    private void scanSid(ScanContext ctx, Path sid) {
        List<String> recent = new ArrayList<>();
        Instant dirMod = Util.modified(sid);
        int count = 0;
        try (Stream<Path> s = Files.list(sid)) {
            for (Path p : (Iterable<Path>) s::iterator) {
                String n = p.getFileName().toString();
                if (!n.startsWith("$I")) continue;
                count++;
                Entry e = parse(p);
                if (e == null) continue;
                String file = e.path.substring(Math.max(e.path.lastIndexOf('\\'), e.path.lastIndexOf('/')) + 1);
                String kw = ctx.rules().keywordHit(file);
                dev.acdetect.core.Rules.ToolHit th = ctx.rules().classifyTool(file);
                String tool = th != null && th.kind() == dev.acdetect.core.Rules.ToolKind.CHEAT ? th.fragment() : null;
                if (kw != null || tool != null || ctx.rules().signatureHit(e.path) != null) {
                    ctx.report().add(Finding.at(Severity.HIGH, M, "Cheat/injector-named file in Recycle Bin", e.path + " (" + e.size + " B)", e.deleted));
                } else if (ctx.inWindow(e.deleted) && EXT.contains(Util.ext(file))) {
                    recent.add(e.deleted + "  " + e.path);
                } else if (ctx.inWindow(e.deleted) && e.path.toLowerCase().contains("minecraft")) {
                    recent.add(e.deleted + "  " + e.path);
                }
            }
        } catch (IOException e) {
            return; // other users' bins are not readable - expected
        }
        if (!recent.isEmpty()) ctx.report().add(Severity.MEDIUM, M, "Executables / Minecraft files deleted to Recycle Bin in window",
                Util.limit(recent, 30));
        if (count == 0 && ctx.inWindow(dirMod)) ctx.report().add(Finding.at(Severity.LOW, M,
                "Recycle Bin was emptied inside the time window", sid.toString(), dirMod));
    }

    private record Entry(String path, long size, Instant deleted) {}

    static Entry parse(Path p) {
        try {
            byte[] b = Files.readAllBytes(p);
            if (b.length < 28) return null;
            ByteBuffer bb = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
            long version = bb.getLong(0);
            long size = bb.getLong(8);
            Instant when = Util.fromFileTime(bb.getLong(16));
            String path;
            if (version == 2) {
                int chars = bb.getInt(24);
                int len = Math.min(chars * 2, b.length - 28);
                path = new String(b, 28, len, StandardCharsets.UTF_16LE);
            } else {
                path = new String(b, 24, Math.min(520, b.length - 24), StandardCharsets.UTF_16LE);
            }
            int nul = path.indexOf('\0');
            if (nul >= 0) path = path.substring(0, nul);
            return new Entry(path, size, when);
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }
}
