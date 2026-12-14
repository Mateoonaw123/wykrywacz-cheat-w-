package dev.acdetect.forensics;

import dev.acdetect.core.Finding;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.List;

/** Windows event logs that were cleared (System 104, Security 1102). */
public final class EventLogScanner implements Scanner {
    private static final String M = "forensics.eventlog";

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) throws Exception {
        if (!ScanContext.isWindows()) { ctx.report().note(M, "Windows only - skipped."); return; }
        query(ctx, "System", 104, "System/Application event log was cleared");
        query(ctx, "Security", 1102, "Security audit log was cleared");
    }

    private void query(ScanContext ctx, String log, int id, String title) throws Exception {
        Util.Exec r = Util.run(60, "wevtutil", "qe", log, "/q:*[System[(EventID=" + id + ")]]", "/f:text", "/c:20", "/rd:true");
        if (r.exit() != 0) {
            ctx.report().note(M, "wevtutil " + log + " failed (Security needs administrator): " + String.join(" ", r.lines()));
            return;
        }
        List<String> lines = r.lines();
        for (String l : lines) {
            String s = l.strip();
            // English "Date:", Polish "Data:" etc. - accept any "<word>: <ISO timestamp>"
            int c = s.indexOf(':');
            if (c < 0 || c > 12) continue;
            Instant t = parse(s.substring(c + 1).strip());
            if (t == null) continue;
            Severity sev = ctx.inWindow(t) ? Severity.HIGH : Severity.LOW;
            ctx.report().add(Finding.at(sev, M, title + " (event " + id + ")", log + " log", t));
        }
    }

    private static Instant parse(String s) {
        try { return OffsetDateTime.parse(s).toInstant(); } catch (Exception ignored) { }
        try { return Instant.parse(s); } catch (Exception ignored) { }
        try {
            String t = s.length() >= 19 ? s.substring(0, 19) : s;
            return LocalDateTime.parse(t).atZone(ZoneId.systemDefault()).toInstant();
        } catch (Exception e) { return null; }
    }
}
