package dev.acdetect.live;

import com.sun.tools.attach.VirtualMachine;
import dev.acdetect.core.Finding;
import dev.acdetect.core.Report;
import dev.acdetect.core.Rules;
import dev.acdetect.core.ScanContext;
import dev.acdetect.core.Scanner;
import dev.acdetect.core.Severity;
import dev.acdetect.core.Util;

import javax.management.MBeanServerConnection;
import javax.management.remote.JMXConnector;
import javax.management.remote.JMXConnectorFactory;
import javax.management.remote.JMXServiceURL;
import java.lang.management.ManagementFactory;
import java.lang.management.RuntimeMXBean;
import java.lang.management.ThreadInfo;
import java.lang.management.ThreadMXBean;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Attaches to running Minecraft JVMs (read-only: no agent is loaded) and inspects:
 * JVM arguments, Java agents, class loaders and loaded classes, runtime class redefinitions,
 * threads and native libraries.
 */
public final class LiveJvmScanner implements Scanner {

    private static final String M = "live";

    @Override public String id() { return M; }

    @Override
    public void scan(ScanContext ctx) {
        Report report = ctx.report();
        List<JvmLocator.Target> targets = JvmLocator.find(report, ctx.targetPid());
        if (targets.isEmpty()) {
            report.note(M, "No running Minecraft JVM found. Start the game (or pass --pid) to run live checks.");
            return;
        }
        for (JvmLocator.Target t : targets) {
            try {
                scanOne(ctx, t);
            } catch (Throwable e) {
                report.add(Severity.MEDIUM, M + ".attach", "Could not attach to JVM " + t.pid(),
                        e.getClass().getSimpleName() + ": " + e.getMessage()
                                + "\nRun the detector as the same user as the game, with a JDK (not a JRE)."
                                + "\nA JVM started with -XX:+DisableAttachMechanism also refuses attach - check its arguments.");
            }
        }
    }

    private void scanOne(ScanContext ctx, JvmLocator.Target t) throws Exception {
        Report report = ctx.report();
        String tag = "pid " + t.pid();
        report.note(M, "Inspecting " + tag + " - " + t.displayName());
        VirtualMachine vm = VirtualMachine.attach(Long.toString(t.pid()));
        try {
            Properties sys = vm.getSystemProperties();
            Properties agentProps = vm.getAgentProperties();
            String jmxAddress = vm.startLocalManagementAgent();
            JMXConnector connector = JMXConnectorFactory.connect(new JMXServiceURL(jmxAddress));
            try {
                MBeanServerConnection conn = connector.getMBeanServerConnection();
                RuntimeMXBean rt = ManagementFactory.newPlatformMXBeanProxy(conn,
                        ManagementFactory.RUNTIME_MXBEAN_NAME, RuntimeMXBean.class);
                ThreadMXBean threads = ManagementFactory.newPlatformMXBeanProxy(conn,
                        ManagementFactory.THREAD_MXBEAN_NAME, ThreadMXBean.class);
                DiagnosticCommands dcmd = new DiagnosticCommands(conn);

                List<String> args = rt.getInputArguments();
                Instant vmStart = Instant.ofEpochMilli(rt.getStartTime());
                report.add(Finding.at(Severity.INFO, M + ".info", "Minecraft JVM " + tag,
                        "java " + sys.getProperty("java.version") + " (" + sys.getProperty("java.vm.name") + ")"
                                + "\nmain: " + sys.getProperty("sun.java.command", "?")
                                + "\nargs: " + String.join(" ", args), vmStart));

                boolean staticAgent = checkArguments(ctx, tag, args, sys);
                checkAgentProperties(ctx, tag, agentProps);

                LoaderData loaders = parseClassLoaders(safe(report, () -> dcmd.run("vmClassloaders", "show-classes")));
                checkClassLoaders(ctx, tag, loaders);
                List<Path> modPaths = modPaths(ctx, sys, args);
                ClassIndex index = ClassIndex.build(sys.getProperty("java.class.path"), modPaths, sys.getProperty("user.dir"));
                report.note(M, tag + ": indexed " + index.classpath.size() + " class-path classes and "
                        + index.mods.size() + " mod classes from " + index.jars + " jars");
                checkClasses(ctx, tag, loaders, index);

                String events = safe(report, () -> dcmd.run("vmEvents"));
                String dynlibs = safe(report, () -> dcmd.run("vmDynlibs"));
                checkRedefinitions(ctx, tag, events);
                checkNativeLibraries(ctx, tag, dynlibs, sys);
                checkInstrumentation(ctx, tag, loaders, dynlibs, events, staticAgent, index);
                checkThreads(ctx, tag, threads.dumpAllThreads(false, false), loaders, index);
            } finally {
                connector.close();
            }
        } finally {
            vm.detach();
        }
    }

    interface Call { String get() throws Exception; }

    /**
     * Game directory (--gameDir / user.dir) and -Dfabric.addMods entries of the target. Game directories are
     * also handed to the forensic Minecraft-folder scan, which otherwise only knows the default .minecraft.
     */
    private static List<Path> modPaths(ScanContext ctx, Properties sys, List<String> args) {
        List<Path> out = new ArrayList<>();
        String userDir = sys.getProperty("user.dir");
        List<Path> gameDirs = new ArrayList<>();
        String cmd = sys.getProperty("sun.java.command", "");
        Matcher m = Pattern.compile("--gameDir\\s+(.+?)(?=\\s+--|$)").matcher(cmd);
        if (m.find()) gameDirs.add(Paths.get(m.group(1).strip()));
        if (userDir != null) gameDirs.add(Paths.get(userDir));
        for (Path g : gameDirs) {
            Path abs = g.toAbsolutePath().normalize();
            out.add(abs.resolve("mods"));
            synchronized (ctx.minecraftDirs()) {
                if (Files.isDirectory(abs) && !ctx.minecraftDirs().contains(abs)) ctx.minecraftDirs().add(abs);
            }
        }
        for (String a : args) {
            if (!a.toLowerCase(Locale.ROOT).startsWith("-dfabric.addmods=")) continue;
            for (String e : a.substring(a.indexOf('=') + 1).split(java.io.File.pathSeparator)) {
                if (e.isBlank()) continue;
                Path p = Paths.get(e);
                if (!p.isAbsolute() && userDir != null) p = Paths.get(userDir).resolve(p);
                out.add(p.normalize());
            }
        }
        return out;
    }

    private static String safe(Report r, Call c) {
        try { return c.get(); }
        catch (Exception e) {
            r.note(M, "Diagnostic command failed: " + e.getMessage());
            return "";
        }
    }

    // ------------------------------------------------------------------ JVM arguments

    /** @return true if a static -javaagent / -agentpath / -agentlib(instrument) is present */
    private boolean checkArguments(ScanContext ctx, String tag, List<String> args, Properties sys) {
        Report r = ctx.report();
        boolean agent = false;
        for (String a : args) {
            String low = a.toLowerCase(Locale.ROOT);
            if (low.startsWith("-javaagent:")) {
                agent = true;
                String jar = a.substring("-javaagent:".length());
                int eq = jar.indexOf('=');
                if (eq > 0) jar = jar.substring(0, eq);
                boolean exists = Files.exists(Paths.get(jar));
                Severity s = !exists ? Severity.HIGH
                        : (ctx.rules().keywordHit(jar) != null ? Severity.HIGH : Severity.MEDIUM);
                r.add(s, M + ".args", "Java agent passed on the command line" + (exists ? "" : " - agent JAR NO LONGER EXISTS"),
                        tag + ": " + a + (low.contains("authlib") ? "\n(authlib-injector is a common non-cheat agent used by offline launchers)" : ""));
            } else if (low.startsWith("-agentpath:") || low.startsWith("-agentlib:")) {
                agent = true;
                boolean jdwp = low.startsWith("-agentlib:jdwp");
                String path = low.startsWith("-agentpath:") ? a.substring("-agentpath:".length()).split("=", 2)[0] : null;
                boolean missing = path != null && !Files.exists(Paths.get(path));
                r.add(jdwp ? Severity.MEDIUM : (missing ? Severity.CRITICAL : Severity.HIGH), M + ".args",
                        jdwp ? "Debugger (JDWP) enabled - allows full runtime code modification"
                             : "Native JVMTI agent loaded at startup" + (missing ? " - library NO LONGER EXISTS" : ""),
                        tag + ": " + a);
            } else if (low.startsWith("-xbootclasspath/a") || low.startsWith("-xbootclasspath/p") || low.startsWith("-xbootclasspath:")) {
                r.add(Severity.HIGH, M + ".args", "Boot class path modified", tag + ": " + a);
            } else if (low.equals("-noverify") || low.startsWith("-xverify:none") || low.contains("bytecodeverification") ) {
                r.add(Severity.MEDIUM, M + ".args", "Bytecode verification disabled", tag + ": " + a);
            } else if (low.contains("enabledynamicagentloading")) {
                r.add(low.contains("+") ? Severity.MEDIUM : Severity.INFO, M + ".args",
                        "Dynamic agent loading flag set explicitly", tag + ": " + a);
            } else if (low.contains("disableattachmechanism")) {
                r.add(Severity.MEDIUM, M + ".args", "Attach mechanism disabled (anti-analysis)", tag + ": " + a);
            } else if (low.startsWith("-djdk.attach.allowattachself")) {
                r.add(Severity.MEDIUM, M + ".args", "Self-attach allowed (lets code inside the game load agents into itself)", tag + ": " + a);
            } else if (low.startsWith("-djava.system.class.loader") || low.startsWith("-djava.security.manager")) {
                r.add(Severity.MEDIUM, M + ".args", "Custom system class loader / security manager", tag + ": " + a);
            } else if (low.startsWith("-dfabric.addmods")) {
                // Launchers (TLauncher, Prism, ...) use this to add e.g. Sodium. The listed jars are scanned
                // by the mods/class checks, so this is informational only.
                r.add(Severity.INFO, M + ".args", "Extra mod paths passed by the launcher (scanned like mods/)", tag + ": " + a);
            } else if (low.startsWith("-dfml.coremods") || low.startsWith("-dfml.coremodslist")) {
                r.add(Severity.MEDIUM, M + ".args", "Extra coremods injected through a system property", tag + ": " + a);
            } else if (low.contains("-xx:-useperfdata") || low.contains("+perfdisablesharedmem")) {
                r.add(Severity.MEDIUM, M + ".args", "Performance data hidden (JVM invisible to jps/jcmd)", tag + ": " + a);
            } else if (ctx.rules().keywordHit(a) != null) {
                r.add(Severity.HIGH, M + ".args", "Suspicious keyword in JVM argument", tag + ": " + a);
            }
        }
        String cp = sys.getProperty("java.class.path", "");
        for (String entry : cp.split(java.io.File.pathSeparator)) {
            if (entry.isBlank()) continue;
            String hit = ctx.rules().keywordHit(entry);
            if (hit != null) r.add(Severity.HIGH, M + ".classpath", "Suspicious class path entry (" + hit + ")", tag + ": " + entry);
            Path cpEntry = Paths.get(entry);
            if (!cpEntry.isAbsolute() && sys.getProperty("user.dir") != null) cpEntry = Paths.get(sys.getProperty("user.dir")).resolve(cpEntry);
            if (!Files.exists(cpEntry)) {
                r.add(Severity.MEDIUM, M + ".classpath", "Class path entry no longer exists on disk", tag + ": " + entry);
            }
        }
        return agent;
    }

    private void checkAgentProperties(ScanContext ctx, String tag, Properties agentProps) {
        String jvmArgs = agentProps.getProperty("sun.jvm.args", "");
        if (jvmArgs.contains("-javaagent") || jvmArgs.contains("-agentpath")) {
            ctx.report().add(Severity.INFO, M + ".args", "Agent arguments (raw sun.jvm.args)", tag + ": " + jvmArgs);
        }
    }

    // ------------------------------------------------------------------ class loaders / classes

    /** Loader description -> classes loaded by it. */
    record LoaderData(Map<String, List<String>> classesByLoader) {
        Set<String> loaderTypes() {
            Set<String> s = new LinkedHashSet<>();
            for (String l : classesByLoader.keySet()) s.add(loaderType(l));
            return s;
        }
        boolean hasModLoader() {
            for (String l : classesByLoader.keySet()) {
                String low = l.toLowerCase(Locale.ROOT);
                if (low.contains("knotclassloader") || low.contains("modlauncher") || low.contains("cpw.mods")
                        || low.contains("launchclassloader") || low.contains("securemodule") || low.contains("neoforged")) return true;
            }
            return false;
        }
        boolean isLoaded(String cls) {
            for (List<String> c : classesByLoader.values()) if (c.contains(cls)) return true;
            return false;
        }
        String loaderOf(String cls) {
            for (Map.Entry<String, List<String>> e : classesByLoader.entrySet()) if (e.getValue().contains(cls)) return e.getKey();
            return null;
        }
    }

    private static final Pattern LOADER_LINE = Pattern.compile("^[\\s|]*\\+--\\s*(.+)$");
    private static final Pattern CLASS_TOKEN = Pattern.compile("^[\\w$.\\[;/]+$");

    static LoaderData parseClassLoaders(String out) {
        Map<String, List<String>> map = new LinkedHashMap<>();
        String current = null;
        for (String raw : out.split("\\R")) {
            Matcher lm = LOADER_LINE.matcher(raw);
            if (lm.matches()) {
                current = lm.group(1).strip();
                map.computeIfAbsent(current, k -> new ArrayList<>());
                continue;
            }
            if (current == null) continue;
            String s = raw.replaceFirst("^[\\s|]*", "");
            boolean hidden = false;
            if (s.startsWith("Classes:")) s = s.substring("Classes:".length()).strip();
            else if (s.startsWith("Hidden Classes:")) { s = s.substring("Hidden Classes:".length()).strip(); hidden = true; }
            if (s.isEmpty() || s.startsWith("[") || s.startsWith("(")) continue;
            String token = s.split("\\s+")[0];
            if (!CLASS_TOKEN.matcher(token).matches() || !token.contains(".") && token.length() > 60) continue;
            if (hidden) token = token + " (hidden)";
            map.get(current).add(token);
        }
        return new LoaderData(map);
    }

    /** "\"app\", jdk.internal.loader.ClassLoaders$AppClassLoader" -> "jdk.internal.loader.ClassLoaders$AppClassLoader". */
    static String loaderType(String loaderDesc) {
        if (loaderDesc.startsWith("<")) return loaderDesc; // <bootstrap>
        String d = loaderDesc;
        int comma = d.lastIndexOf(',');
        if (comma >= 0) d = d.substring(comma + 1);
        d = d.strip();
        int sp = d.indexOf(' ');
        return sp > 0 ? d.substring(0, sp) : d;
    }

    private void checkClassLoaders(ScanContext ctx, String tag, LoaderData data) {
        Rules rules = ctx.rules();
        for (Map.Entry<String, List<String>> e : data.classesByLoader().entrySet()) {
            String type = loaderType(e.getKey());
            if (type.startsWith("<")) continue;
            if (rules.isTrustedLoader(type)) continue;
            int n = e.getValue().size();
            Severity s;
            String why;
            if (rules.signatureHit(type) != null || rules.keywordHit(type) != null) {
                s = Severity.CRITICAL; why = "Class loader belongs to a known cheat / suspicious name";
            } else if (type.equals("java.net.URLClassLoader") || type.equals("java.security.SecureClassLoader")) {
                s = Severity.MEDIUM; why = "Generic JDK class loader created at runtime (used by injected loaders, but also by some mods)";
            } else if (n == 0) {
                s = Severity.LOW; why = "Unknown class loader without classes";
            } else {
                s = Severity.HIGH; why = "Unknown custom class loader";
            }
            ctx.report().add(s, M + ".classloader", why,
                    tag + ": " + e.getKey() + " (" + n + " classes)\n" + Util.limit(e.getValue(), 15));
        }
    }

    private void checkClasses(ScanContext ctx, String tag, LoaderData data, ClassIndex index) {
        Rules rules = ctx.rules();
        boolean modded = data.hasModLoader();
        Map<String, List<String>> unknownPackages = new TreeMap<>();
        List<String> keywordHits = new ArrayList<>();
        Map<String, List<String>> signatureHits = new TreeMap<>();
        for (Map.Entry<String, List<String>> e : data.classesByLoader().entrySet()) {
            for (String cls : e.getValue()) {
                String c = cls.replace(" (hidden)", "");
                if (c.startsWith("[")) continue;
                String sig = rules.signatureHit(c);
                if (sig != null) { signatureHits.computeIfAbsent(sig, k -> new ArrayList<>()).add(c + "  <- " + e.getKey()); continue; }
                if (rules.isTrustedPackage(c) || index.onClasspath(c)) continue;
                String kw = rules.keywordHit(c);
                if (kw != null) keywordHits.add(c + "  [" + kw + "]  <- " + e.getKey());
                if (index.known(c)) continue; // shipped in a mod jar from the mods folder
                int dot = c.lastIndexOf('.');
                String pkg = dot < 0 ? "(default package)" : topPackage(c.substring(0, dot));
                unknownPackages.computeIfAbsent(pkg, k -> new ArrayList<>()).add(c);
            }
        }
        signatureHits.forEach((sig, list) -> ctx.report().add(Severity.CRITICAL, M + ".classes",
                "Known cheat client classes loaded in memory (" + sig + ")", tag + "\n" + Util.limit(list, 20)));
        if (!keywordHits.isEmpty()) {
            ctx.report().add(Severity.HIGH, M + ".classes", "Loaded classes with cheat-related names",
                    tag + "\n" + Util.limit(keywordHits, 30));
        }
        if (!unknownPackages.isEmpty()) {
            List<String> lines = new ArrayList<>();
            unknownPackages.forEach((p, l) -> lines.add(p + "  (" + l.size() + " classes, e.g. " + l.get(0) + ")"));
            List<String> defaultPkg = unknownPackages.get("(default package)");
            if (!modded) {
                ctx.report().add(Severity.HIGH, M + ".classes",
                        "Vanilla client has classes that are not in any jar it was started with",
                        tag + " - no mod loader detected, so these were most likely injected:\n" + Util.limit(lines, 40));
            } else {
                ctx.report().add(Severity.LOW, M + ".classes",
                        "Classes from packages outside the allow-list (mods are expected here; review the list)",
                        tag + "\n" + Util.limit(lines, 60));
                if (defaultPkg != null && defaultPkg.size() > 0) {
                    ctx.report().add(Severity.MEDIUM, M + ".classes",
                            "Classes in the default package (typical for obfuscated injected code)",
                            tag + "\n" + Util.limit(defaultPkg, 20));
                }
            }
        }
    }

    private static String topPackage(String pkg) {
        String[] p = pkg.split("\\.");
        return p.length <= 2 ? pkg : p[0] + "." + p[1] + "." + p[2];
    }

    // ------------------------------------------------------------------ redefinitions / instrumentation

    private static final Pattern REDEFINED = Pattern.compile("redefined class name=([^,\\s]+)");

    private void checkRedefinitions(ScanContext ctx, String tag, String events) {
        String section = section(events, "Classes redefined");
        if (section == null) {
            ctx.report().note(M, "VM.events has no 'Classes redefined' section on this JVM version - redefinition check skipped.");
            return;
        }
        List<String> mc = new ArrayList<>(), other = new ArrayList<>();
        for (String line : section.split("\\R")) {
            Matcher m = REDEFINED.matcher(line);
            if (!m.find()) continue;
            String cls = m.group(1);
            (cls.startsWith("net.minecraft") || cls.startsWith("com.mojang") ? mc : other).add(line.strip());
        }
        if (!mc.isEmpty()) ctx.report().add(Severity.CRITICAL, M + ".redefine",
                "Minecraft classes were redefined at runtime (bytecode patched after load)", tag + "\n" + Util.limit(mc, 20));
        if (!other.isEmpty()) ctx.report().add(Severity.HIGH, M + ".redefine",
                "Classes were redefined/retransformed at runtime", tag + "\n" + Util.limit(other, 20));
    }

    private void checkInstrumentation(ScanContext ctx, String tag, LoaderData loaders, String dynlibs,
                                      String events, boolean staticAgent, ClassIndex index) {
        boolean implLoaded = loaders.isLoaded("sun.instrument.InstrumentationImpl");
        boolean libLoaded = dynlibs.toLowerCase(Locale.ROOT).matches("(?s).*(instrument\\.dll|libinstrument\\.so|libinstrument\\.dylib).*");
        String dllEvents = section(events, "Dll operation events");
        boolean libEvent = dllEvents != null && dllEvents.toLowerCase(Locale.ROOT).contains("instrument");
        if ((implLoaded || libLoaded) && !staticAgent) {
            ctx.report().add(Severity.CRITICAL, M + ".agent",
                    "Java agent was attached DYNAMICALLY at runtime (instrumentation active, but no -javaagent in arguments)",
                    tag + "\nInstrumentationImpl loaded: " + implLoaded + ", libinstrument mapped: " + libLoaded
                            + (libEvent ? "\nVM.events:\n" + grep(dllEvents, "instrument") : ""));
        } else if (implLoaded || libLoaded) {
            ctx.report().add(Severity.INFO, M + ".agent", "Instrumentation active (explained by a -javaagent argument)", tag);
        }
        // Agent classes are loaded by the system/app loader and have Agent-Class / Premain-Class entry points.
        List<String> agentLike = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : loaders.classesByLoader().entrySet()) {
            for (String c : e.getValue()) {
                if (c.startsWith("sun.") || c.startsWith("jdk.") || c.startsWith("java.")) continue;
                if (c.endsWith("Agent") || c.contains(".agent.") || c.endsWith("Premain") || c.endsWith("AgentMain")) {
                    if (!ctx.rules().isTrustedPackage(c) && !index.onClasspath(c)) agentLike.add(c + "  <- " + e.getKey());
                }
            }
        }
        if (!agentLike.isEmpty() && (implLoaded || libLoaded)) {
            ctx.report().add(Severity.HIGH, M + ".agent", "Probable agent entry classes", tag + "\n" + Util.limit(agentLike, 15));
        }
    }

    // ------------------------------------------------------------------ native libraries

    private static final Pattern LIB_PATH = Pattern.compile(
            "((?:[A-Za-z]:\\\\|/)[^\\r\\n]*?\\.(?:dll|so(?:\\.[0-9.]+)?|dylib|jnilib))\\s*$", Pattern.CASE_INSENSITIVE);

    private void checkNativeLibraries(ScanContext ctx, String tag, String dynlibs, Properties sys) {
        Set<String> libs = new LinkedHashSet<>();
        for (String line : dynlibs.split("\\R")) {
            Matcher m = LIB_PATH.matcher(line.strip());
            if (m.find()) libs.add(m.group(1).strip());
        }
        String javaHome = sys.getProperty("java.home", "~~").toLowerCase(Locale.ROOT);
        String tmp = System.getProperty("java.io.tmpdir", "~~").toLowerCase(Locale.ROOT);
        List<String> unknown = new ArrayList<>();
        for (String lib : libs) {
            String low = lib.toLowerCase(Locale.ROOT).replace('/', '\\');
            String lowFwd = lib.toLowerCase(Locale.ROOT);
            if (low.startsWith("c:\\windows\\") || lowFwd.startsWith("/usr/") || lowFwd.startsWith("/lib")
                    || lowFwd.startsWith("/system/") || lowFwd.startsWith(javaHome) || low.startsWith(javaHome.replace('/', '\\'))) continue;
            boolean exists = Files.exists(Paths.get(lib));
            String kw = ctx.rules().keywordHit(Paths.get(lib).getFileName().toString());
            if (!exists) {
                ctx.report().add(Severity.CRITICAL, M + ".natives",
                        "Native library is loaded in the game but its file was DELETED from disk (self-destruct pattern)", tag + ": " + lib);
            } else if (kw != null) {
                ctx.report().add(Severity.HIGH, M + ".natives", "Native library with suspicious name (" + kw + ")", tag + ": " + lib);
            } else if (low.contains("jnativehook")) {
                ctx.report().add(Severity.INFO, M + ".natives",
                        "Global keyboard/mouse hook library loaded in the game (used by autoclickers - allowed by default)", tag + ": " + lib);
            } else if (ctx.rules().isTrustedNative(lib)) {
                // known library extracted by a mod / Java library (voice chat codecs, imgui, lwjgl ...)
            } else if (low.contains("lwjgl") || low.contains("jna") || low.contains("\\natives\\") || lowFwd.contains("/natives/")
                    || low.contains("\\program files") || low.contains("nvidia") || low.contains("amd") || low.contains("discord")
                    || low.contains("obs-") || low.contains("steam") || low.contains("openal") || low.contains("glfw")) {
                // expected / overlay libraries
            } else if (low.startsWith(tmp.replace('/', '\\')) || lowFwd.startsWith(tmp) || low.contains("\\temp\\") || low.contains("\\downloads\\")
                    || low.contains("\\desktop\\")) {
                ctx.report().add(Severity.MEDIUM, M + ".natives", "Unknown native library loaded from a temp/download/desktop folder", tag + ": " + lib);
            } else {
                unknown.add(lib);
            }
        }
        if (!unknown.isEmpty()) ctx.report().add(Severity.LOW, M + ".natives",
                "Non-system native libraries (review)", tag + "\n" + Util.limit(unknown, 40));
    }

    // ------------------------------------------------------------------ threads

    private void checkThreads(ScanContext ctx, String tag, ThreadInfo[] infos, LoaderData loaders, ClassIndex index) {
        Rules rules = ctx.rules();
        boolean modded = loaders.hasModLoader();
        List<String> suspiciousNames = new ArrayList<>(), suspiciousStacks = new ArrayList<>(), all = new ArrayList<>();
        for (ThreadInfo ti : infos) {
            if (ti == null) continue;
            String name = ti.getThreadName();
            all.add(name);
            // "Timer hack thread" is a vanilla Minecraft thread - do not flag it.
            if (!name.equals("Timer hack thread") && rules.keywordHit(name) != null) suspiciousNames.add(name);
            for (StackTraceElement f : ti.getStackTrace()) {
                String c = f.getClassName();
                if (rules.signatureHit(c) != null
                        || (!rules.isTrustedPackage(c) && !index.onClasspath(c) && rules.keywordHit(c) != null)) {
                    suspiciousStacks.add("\"" + name + "\" at " + f);
                    break;
                }
                if (!modded && !rules.isTrustedPackage(c) && !index.known(c)) {
                    suspiciousStacks.add("\"" + name + "\" runs code outside Minecraft/JDK: " + f);
                    break;
                }
            }
        }
        if (!suspiciousNames.isEmpty()) ctx.report().add(Severity.HIGH, M + ".threads",
                "Threads with cheat-related names", tag + "\n" + Util.limit(suspiciousNames, 20));
        if (!suspiciousStacks.isEmpty()) ctx.report().add(Severity.HIGH, M + ".threads",
                "Threads executing suspicious / foreign code", tag + "\n" + Util.limit(suspiciousStacks, 20));
        if (ctx.verbose()) ctx.report().add(Severity.INFO, M + ".threads", "All threads (" + all.size() + ")", Util.limit(all, 200));
    }

    // ------------------------------------------------------------------ helpers

    /** Extracts one "Title (N events):" block of VM.events output. */
    static String section(String events, String title) {
        int i = events.indexOf(title + " (");
        if (i < 0) return null;
        int end = events.indexOf("\n\n", i);
        return end < 0 ? events.substring(i) : events.substring(i, end);
    }

    private static String grep(String text, String needle) {
        List<String> out = new ArrayList<>();
        for (String l : text.split("\\R")) if (l.toLowerCase(Locale.ROOT).contains(needle)) out.add(l.strip());
        return Util.limit(out, 10);
    }
}
