package dev.acdetect.live;

import com.sun.tools.attach.VirtualMachine;
import com.sun.tools.attach.VirtualMachineDescriptor;
import dev.acdetect.core.Report;
import dev.acdetect.core.Severity;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Finds Minecraft JVMs on this machine. */
public final class JvmLocator {
    static final String[] MC_MARKERS = {
            "net.minecraft.client.main.main",
            "net.fabricmc.loader.impl.launch.knot.knotclient",
            "net.fabricmc.loader.launch.knot.knotclient",
            "org.quiltmc.loader.impl.launch.knot.knotclient",
            "cpw.mods.bootstraplauncher.bootstraplauncher",
            "net.minecraftforge.bootstrap.forgebootstrap",
            "net.neoforged.fml.startup",
            "net.minecraft.launchwrapper.launch",
            "minecraft", ".minecraft", "lunar", "genesis", "badlion", "feather"
    };

    public record Target(long pid, String displayName) {}

    private JvmLocator() {}

    /** Currently running game: its JVM pids, the earliest start time and the --gameDir folders. */
    public record GameSession(List<Long> pids, java.time.Instant started, List<java.nio.file.Path> gameDirs) {}

    public static GameSession detectSession(Long forcedPid) {
        List<Long> pids = new ArrayList<>();
        List<java.nio.file.Path> dirs = new ArrayList<>();
        java.time.Instant start = null;
        long self = ProcessHandle.current().pid();
        for (VirtualMachineDescriptor d : VirtualMachine.list()) {
            long pid;
            try { pid = Long.parseLong(d.id()); } catch (NumberFormatException e) { continue; }
            if (pid == self) continue;
            if (forcedPid != null ? pid != forcedPid : !looksLikeMinecraft(d.displayName())) continue;
            pids.add(pid);
            java.util.Optional<java.time.Instant> st = ProcessHandle.of(pid).flatMap(h -> h.info().startInstant());
            if (st.isPresent() && (start == null || st.get().isBefore(start))) start = st.get();
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("--gameDir\\s+(.+?)(?=\\s+--|$)").matcher(d.displayName());
            if (m.find()) {
                java.nio.file.Path g = java.nio.file.Paths.get(m.group(1).strip()).toAbsolutePath().normalize();
                if (!dirs.contains(g)) dirs.add(g);
            }
        }
        if (forcedPid != null && pids.isEmpty()) {
            pids.add(forcedPid);
            start = ProcessHandle.of(forcedPid).flatMap(h -> h.info().startInstant()).orElse(null);
        }
        return new GameSession(pids, start, dirs);
    }

    public static boolean looksLikeMinecraft(String text) {
        if (text == null) return false;
        String s = text.toLowerCase(Locale.ROOT);
        for (String m : MC_MARKERS) if (s.contains(m)) return true;
        return false;
    }

    /**
     * Returns attachable Minecraft JVMs. Also reports java processes that run Minecraft but are NOT
     * visible to the Attach API (hsperfdata disabled / attach disabled) - a common anti-analysis trick.
     */
    public static List<Target> find(Report report, Long forcedPid) {
        List<Target> out = new ArrayList<>();
        Set<Long> visible = new HashSet<>();
        long self = ProcessHandle.current().pid();
        for (VirtualMachineDescriptor d : VirtualMachine.list()) {
            long pid;
            try { pid = Long.parseLong(d.id()); } catch (NumberFormatException e) { continue; }
            visible.add(pid);
            if (pid == self) continue;
            if (forcedPid != null ? pid == forcedPid : looksLikeMinecraft(d.displayName())) {
                out.add(new Target(pid, d.displayName()));
            }
        }
        if (forcedPid != null && out.isEmpty()) {
            // Not listed (e.g. -XX:-UsePerfData) but attach by pid can still work.
            out.add(new Target(forcedPid, "(pid given explicitly, not listed by Attach API)"));
            report.add(Severity.MEDIUM, "live.locator", "Target JVM is not visible in the Attach API list",
                    "pid " + forcedPid + " - usually caused by -XX:-UsePerfData or -XX:+PerfDisableSharedMem,"
                            + " which hides the JVM from tools like jps/jcmd.");
        }
        // Cross-check every running java process.
        ProcessHandle.allProcesses().forEach(ph -> {
            ProcessHandle.Info info = ph.info();
            String cmd = info.command().orElse("");
            String exe = cmd.toLowerCase(Locale.ROOT);
            if (!(exe.endsWith("java") || exe.endsWith("javaw") || exe.endsWith("java.exe") || exe.endsWith("javaw.exe"))) return;
            if (visible.contains(ph.pid()) || ph.pid() == self) return;
            String line = info.commandLine().orElse(cmd + " " + String.join(" ", info.arguments().orElse(new String[0])));
            String low = line.toLowerCase(Locale.ROOT);
            boolean mc = looksLikeMinecraft(line);
            boolean antiAttach = low.contains("disableattachmechanism") || low.contains("-usperfdata")
                    || low.contains("-useperfdata") || low.contains("perfdisablesharedmem");
            if (mc || antiAttach) {
                report.add(mc ? Severity.HIGH : Severity.MEDIUM, "live.locator",
                        "Java process hidden from the Attach API" + (mc ? " (looks like Minecraft)" : ""),
                        "pid " + ph.pid() + ": " + line);
            } else {
                report.add(Severity.INFO, "live.locator", "Java process not visible to Attach API",
                        "pid " + ph.pid() + ": " + cmd + " (may belong to another user or a different JVM vendor)");
            }
        });
        return out;
    }
}
