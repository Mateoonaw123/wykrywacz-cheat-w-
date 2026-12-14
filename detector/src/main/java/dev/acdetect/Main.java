package dev.acdetect;

import dev.acdetect.core.Report;
import dev.acdetect.core.Rules;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.forensics.BamScanner;
import dev.acdetect.forensics.EventLogScanner;
import dev.acdetect.forensics.MinecraftDirScanner;
import dev.acdetect.forensics.PrefetchScanner;
import dev.acdetect.forensics.RecycleBinScanner;
import dev.acdetect.forensics.TempScanner;
import dev.acdetect.forensics.UsnJournalScanner;
import dev.acdetect.live.LiveJvmScanner;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class Main {
    private static final String USAGE = """
            MC Inject Detector - finds injected Minecraft cheats and traces of their self-destruct.

            usage: java -jar mc-inject-detector.jar [live|forensics|all] [options]

              live        attach (read-only) to running Minecraft JVMs and inspect them
              forensics   look for traces on disk (temp, .minecraft, prefetch, USN, recycle bin, BAM, event logs)
              all         both (default)

            options:
              --pid <pid>        inspect this JVM even if it does not look like Minecraft
              (default)          GAME-SESSION MODE: if Minecraft is running, only the launcher/game directory you are
                                 playing on and only events since that game process started are reported
              --hours <n>        use a fixed window of n hours instead (also scans the default .minecraft)
              --mc-dir <path>    game directory to inspect (repeatable)
              --lav <path>       NirSoft LastActivityView.exe (default: %LOCALAPPDATA%\\acdetect\\lav\\)
              --strings <file>   extra memory strings, one per line (System Informer "Strings" search)
              --mem-process <n>  also search memory of processes with this exe name (repeatable, e.g. explorer.exe)
              --no-memory        skip the memory string search
              --no-usn           skip reading the full USN journal
              --rules <file>     extra rule file (same format as default-rules.txt)
              --usn              read the full NTFS USN journal (default in game-session mode)
              --min <severity>   hide findings below INFO|LOW|MEDIUM|HIGH|CRITICAL (default LOW)
              --json <file>      also write a JSON report
              --brand <name>     screenshare mode: print a Polish verdict block branded with this server name
              --verbose          include extra INFO findings (all threads, all BAM entries)

            exit code: 0 = no MEDIUM+ findings, 1 = MEDIUM, 2 = HIGH or CRITICAL, 3 = usage error
            """;

    public static void main(String[] argv) throws Exception {
        String mode = "all";
        Long pid = null;
        Long hours = null;
        Path lav = null;
        List<Path> stringFiles = new ArrayList<>();
        List<String> memProcesses = new ArrayList<>();
        boolean noMemory = false, noUsn = false;
        String brand = null;
        List<Path> mcDirs = new ArrayList<>(), ruleFiles = new ArrayList<>();
        Path json = null;
        boolean usn = false, verbose = false;
        Severity min = Severity.LOW;
        try {
            for (int i = 0; i < argv.length; i++) {
                String a = argv[i];
                switch (a) {
                    case "live", "forensics", "all" -> mode = a;
                    case "--pid" -> pid = Long.parseLong(argv[++i]);
                    case "--hours" -> hours = Long.parseLong(argv[++i]);
                    case "--lav" -> lav = Paths.get(argv[++i]);
                    case "--strings" -> stringFiles.add(Paths.get(argv[++i]));
                    case "--mem-process" -> memProcesses.add(argv[++i].toLowerCase(Locale.ROOT));
                    case "--no-memory" -> noMemory = true;
                    case "--no-usn" -> noUsn = true;
                    case "--brand" -> brand = argv[++i];
                    case "--mc-dir" -> mcDirs.add(Paths.get(argv[++i]));
                    case "--rules" -> ruleFiles.add(Paths.get(argv[++i]));
                    case "--json" -> json = Paths.get(argv[++i]);
                    case "--min" -> min = Severity.valueOf(argv[++i].toUpperCase(Locale.ROOT));
                    case "--usn" -> usn = true;
                    case "--verbose", "-v" -> verbose = true;
                    case "-h", "--help" -> { System.out.print(USAGE); return; }
                    default -> throw new IllegalArgumentException("unknown argument: " + a);
                }
            }
        } catch (RuntimeException e) {
            System.err.println("error: " + e.getMessage() + "\n");
            System.err.print(USAGE);
            System.exit(3);
            return;
        }
        Report report = new Report();
        dev.acdetect.live.JvmLocator.GameSession session = dev.acdetect.live.JvmLocator.detectSession(pid);
        boolean sessionMode = hours == null && session.started() != null;
        Instant since;
        if (sessionMode) {
            since = session.started();
            report.setCutoff(since);
            if (mcDirs.isEmpty()) mcDirs.addAll(session.gameDirs()); // live scan adds user.dir / --gameDir too
            report.note("main", "GAME-SESSION MODE: only events since the game started at " + since
                    + " (pid " + session.pids() + "). Use --hours <n> for a longer window.");
        } else {
            since = Instant.now().minus(Duration.ofHours(hours == null ? 24 : hours));
            if (mcDirs.isEmpty()) mcDirs.addAll(defaultMinecraftDirs());
            if (hours == null) report.note("main", "No running Minecraft found - using a 24 h window.");
        }
        mcDirs.replaceAll(p -> p.toAbsolutePath().normalize());
        List<Long> memPids = new ArrayList<>();
        if (!memProcesses.isEmpty()) {
            ProcessHandle.allProcesses().forEach(ph -> {
                String exe = ph.info().command().orElse("").toLowerCase(Locale.ROOT).replace('\\', '/');
                String name = exe.substring(exe.lastIndexOf('/') + 1);
                if (memProcesses.contains(name)) memPids.add(ph.pid());
            });
        }
        List<String> memStrings = noMemory ? List.of() : dev.acdetect.live.MemoryStringScanner.load(stringFiles);
        ScanContext ctx = new ScanContext(report, Rules.loadDefault(ruleFiles), since, sessionMode,
                java.util.Collections.synchronizedList(mcDirs), session.pids(), pid,
                !noUsn && (usn || sessionMode), verbose, memStrings, memPids, lav);

        List<Scanner> scanners = new ArrayList<>();
        if (!mode.equals("forensics")) {
            scanners.add(new LiveJvmScanner());
            if (!noMemory) scanners.add(new dev.acdetect.live.MemoryStringScanner());
        }
        if (!mode.equals("live")) {
            scanners.add(new MinecraftDirScanner());
            scanners.add(new TempScanner());
            scanners.add(new PrefetchScanner());
            scanners.add(new UsnJournalScanner());
            scanners.add(new dev.acdetect.forensics.LastActivityViewScanner());
            scanners.add(new RecycleBinScanner());
            scanners.add(new BamScanner());
            scanners.add(new EventLogScanner());
        }
        if (ScanContext.isWindows() && !mode.equals("live")) {
            boolean admin = dev.acdetect.core.Util.isAdminOnWindows();
            if (!admin) report.note("main", "Not running as administrator: Prefetch, USN journal, BAM and Security log checks will be limited.");
        }
        for (Scanner s : scanners) {
            System.err.println("[*] " + s.id());
            try {
                s.scan(ctx);
            } catch (Throwable t) {
                report.note(s.id(), "scanner crashed: " + t);
            }
        }
        System.out.println(report.renderText(min));
        if (brand != null) System.out.println(report.renderVerdictPl(brand));
        if (json != null) {
            report.writeJson(json);
            System.out.println("JSON report written to " + json.toAbsolutePath());
        }
        Severity worst = report.worst();
        System.exit(worst.atLeast(Severity.HIGH) ? 2 : worst == Severity.MEDIUM ? 1 : 0);
    }

    static List<Path> defaultMinecraftDirs() {
        List<Path> out = new ArrayList<>();
        String home = System.getProperty("user.home");
        String appdata = System.getenv("APPDATA");
        List<Path> candidates = new ArrayList<>();
        if (appdata != null) candidates.add(Paths.get(appdata, ".minecraft"));
        candidates.add(Paths.get(home, ".minecraft"));
        candidates.add(Paths.get(home, "Library", "Application Support", "minecraft"));
        for (Path p : candidates) if (Files.isDirectory(p) && !out.contains(p)) out.add(p);
        return out;
    }
}
