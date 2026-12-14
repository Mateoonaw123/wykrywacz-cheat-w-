package dev.acdetect.forensics;

import dev.acdetect.core.Finding;
import dev.acdetect.core.Rules;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Background Activity Moderator (Windows 10 1709+): the registry keeps the full path and last execution
 * time of programs run by each user. Programs that ran recently but no longer exist on disk are a strong
 * "used and deleted" indicator. Requires administrator rights.
 */
public final class BamScanner implements Scanner {
    private static final String M = "forensics.bam";
    private static final String[] KEYS = {
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings"
    };
    private static final Pattern DEVICE = Pattern.compile("^\\\\Device\\\\HarddiskVolume\\d+(\\\\.*)$", Pattern.CASE_INSENSITIVE);

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) throws Exception {
        if (!ScanContext.isWindows()) { ctx.report().note(M, "Windows only - skipped."); return; }
        boolean any = false;
        List<String> deleted = new ArrayList<>(), ranRecently = new ArrayList<>();
        for (String key : KEYS) {
            Util.Exec r = Util.run(30, "reg", "query", key, "/s");
            if (r.exit() != 0) continue;
            any = true;
            for (String line : r.lines()) {
                int i = line.indexOf("REG_BINARY");
                if (i < 0) continue;
                String name = line.substring(0, i).strip();
                String hex = line.substring(i + "REG_BINARY".length()).strip();
                if (!name.startsWith("\\Device\\") || hex.length() < 16) continue;
                Instant when;
                try {
                    byte[] b = HexFormat.of().parseHex(hex.substring(0, 16));
                    when = Util.fromFileTime(ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).getLong());
                } catch (Exception e) { continue; }
                String exe = name.substring(name.lastIndexOf('\\') + 1);
                boolean exists = existsOnAnyDrive(name);
                Rules.ToolHit hit = ctx.rules().classifyTool(exe);
                if (hit != null) {
                    Severity sev = Rules.toolSeverity(hit, ctx.inWindow(when));
                    if (!exists && hit.kind() == Rules.ToolKind.CHEAT) sev = Severity.CRITICAL;
                    ctx.report().add(Finding.at(sev, M,
                            Rules.toolLabel(hit) + " executed" + (exists ? "" : " and since DELETED"), name, when));
                } else if (ctx.inWindow(when) && !exists) {
                    deleted.add(when + "  " + name);
                } else if (ctx.inWindow(when)) {
                    ranRecently.add(when + "  " + name);
                }
            }
        }
        if (!any) { ctx.report().note(M, "BAM registry key not readable (run as administrator, Windows 10 1709+)."); return; }
        if (!deleted.isEmpty()) {
            deleted.sort(null);
            ctx.report().add(Severity.HIGH, M, "Programs executed in window that NO LONGER EXIST on disk", Util.limit(deleted, 40));
        }
        if (!ranRecently.isEmpty() && ctx.verbose()) {
            ranRecently.sort(null);
            ctx.report().add(Severity.INFO, M, "Programs executed in window (BAM)", Util.limit(ranRecently, 80));
        }
    }

    private static boolean existsOnAnyDrive(String devicePath) {
        Matcher m = DEVICE.matcher(devicePath);
        if (!m.matches()) return true; // unknown format: do not claim deletion
        String rest = m.group(1);
        for (File root : File.listRoots()) {
            String drive = root.getPath();
            if (drive.endsWith("\\")) drive = drive.substring(0, drive.length() - 1);
            try { if (Files.exists(Paths.get(drive + rest))) return true; } catch (Exception ignored) { }
        }
        return false;
    }
}
