package dev.acdetect.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Detection rules: keywords, known cheat signatures and allow-lists. */
public final class Rules {
    private final Set<String> keywords = new LinkedHashSet<>();
    private final List<String> signatures = new ArrayList<>();
    private final List<String> trustedPackages = new ArrayList<>();
    private final List<String> trustedLoaders = new ArrayList<>();
    private final List<String> tools = new ArrayList<>();
    private final List<String> antiForensicTools = new ArrayList<>();
    private final List<String> dualUseTools = new ArrayList<>();
    private final List<String> allowedTools = new ArrayList<>();
    private final List<String> trustedNatives = new ArrayList<>();

    private static final Pattern SPLIT = Pattern.compile("[^A-Za-z0-9]+");
    private static final Pattern CAMEL = Pattern.compile("(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])");

    public static Rules loadDefault(List<Path> extra) throws IOException {
        Rules r = new Rules();
        try (InputStream in = Rules.class.getResourceAsStream("/dev/acdetect/default-rules.txt")) {
            if (in == null) throw new IOException("default-rules.txt missing from jar");
            r.parse(new InputStreamReader(in, StandardCharsets.UTF_8));
        }
        for (Path p : extra) {
            try (Reader rd = Files.newBufferedReader(p, StandardCharsets.UTF_8)) { r.parse(rd); }
        }
        return r;
    }

    private void parse(Reader reader) throws IOException {
        BufferedReader br = new BufferedReader(reader);
        String line;
        while ((line = br.readLine()) != null) {
            line = line.strip();
            if (line.isEmpty() || line.startsWith("#")) continue;
            int c = line.indexOf(':');
            if (c < 0) continue;
            String key = line.substring(0, c).strip().toLowerCase(Locale.ROOT);
            String val = line.substring(c + 1).strip();
            if (val.isEmpty()) continue;
            switch (key) {
                case "keyword" -> keywords.add(val.toLowerCase(Locale.ROOT));
                case "signature" -> signatures.add(val);
                case "trusted-package" -> trustedPackages.add(val);
                case "trusted-loader" -> trustedLoaders.add(val);
                case "tool" -> tools.add(val.toLowerCase(Locale.ROOT));
                case "antiforensic-tool" -> antiForensicTools.add(val.toLowerCase(Locale.ROOT));
                case "allowed-tool" -> allowedTools.add(val.toLowerCase(Locale.ROOT));
                case "dual-use-tool" -> dualUseTools.add(val.toLowerCase(Locale.ROOT));
                case "trusted-native" -> trustedNatives.add(val.toLowerCase(Locale.ROOT));
                default -> { /* unknown section: ignore for forward compatibility */ }
            }
        }
    }

    /** Splits "a.b.KillAuraModule$1" into lower case tokens [a, b, kill, aura, module, 1, killaura...]. */
    public static Set<String> tokens(String name) {
        Set<String> out = new LinkedHashSet<>();
        for (String part : SPLIT.split(name)) {
            if (part.isEmpty()) continue;
            out.add(part.toLowerCase(Locale.ROOT));
            String[] camel = CAMEL.split(part);
            for (int i = 0; i < camel.length; i++) {
                out.add(camel[i].toLowerCase(Locale.ROOT));
                // joined neighbours, so "Kill"+"Aura" also yields "killaura"
                if (i + 1 < camel.length) out.add((camel[i] + camel[i + 1]).toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }

    /** First keyword found in the name, or null. */
    public String keywordHit(String name) {
        if (name == null || isOwnArtifact(name)) return null;
        // Obfuscated vanilla/OptiFine classes are 1-4 lower case letters in the default package ("esp", "fqh"):
        // they must never match a keyword.
        String n0 = name;
        int cut = n0.indexOf("/0x");
        if (cut > 0) n0 = n0.substring(0, cut);          // hidden class suffix
        cut = n0.indexOf("$$");
        if (cut > 0) n0 = n0.substring(0, cut);          // $$Lambda, $$EnhancerByCGLIB ...
        name = n0;
        String base = name.replaceFirst("(?i)\\.(class|jar|dll|exe|so|dylib|log|gz|pf|zip)$", "");
        String simple = base.substring(Math.max(Math.max(base.lastIndexOf('.'), base.lastIndexOf('/')), base.lastIndexOf('$')) + 1);
        if (simple.length() <= 4 && simple.equals(simple.toLowerCase(Locale.ROOT))) return null;
        Set<String> t = tokens(name);
        for (String k : keywords) if (t.contains(k)) return k;
        return null;
    }

    /** Known cheat-client package prefix contained in a dotted or slashed class/path name, or null. */
    public String signatureHit(String name) {
        if (name == null) return null;
        String dotted = name.replace('/', '.').replace('\\', '.');
        for (String s : signatures) if (dotted.startsWith(s) || dotted.contains("." + s)) return s;
        return null;
    }

    public boolean isTrustedPackage(String className) {
        for (String p : trustedPackages) if (className.startsWith(p)) return true;
        return false;
    }

    public boolean isTrustedLoader(String loaderClass) {
        for (String p : trustedLoaders) if (loaderClass.startsWith(p)) return true;
        return false;
    }

    /** Files of this detector itself (zip, jar, scripts, repo folder) - never evidence. */
    public static boolean isOwnArtifact(String name) {
        if (name == null) return false;
        String n = name.toLowerCase(Locale.ROOT);
        return n.contains("mc-inject-detector") || n.contains("acdetect") || n.contains("wykrywacz-cheat")
                || n.endsWith("\\scan.ps1") || n.equals("scan.ps1") || n.contains("scan-windows.bat");
    }

    /** Kind of executable, used to grade Prefetch / BAM / USN hits. */
    public enum ToolKind { CHEAT, ANTI_FORENSIC, DUAL_USE, ALLOWED }

    public record ToolHit(String fragment, ToolKind kind) {}

    /** Injector / cheat / anti-forensic / dual-use tool fragment contained in an executable name, or null. */
    public ToolHit classifyTool(String exeName) {
        if (exeName == null || isOwnArtifact(exeName)) return null;
        String n = exeName.toLowerCase(Locale.ROOT);
        for (String t : allowedTools) if (n.contains(t)) return new ToolHit(t, ToolKind.ALLOWED);
        for (String t : tools) if (n.contains(t)) return new ToolHit(t, ToolKind.CHEAT);
        String kw = keywordHit(exeName);
        if (kw != null) return new ToolHit(kw, ToolKind.CHEAT);
        for (String t : antiForensicTools) if (n.contains(t)) return new ToolHit(t, ToolKind.ANTI_FORENSIC);
        for (String t : dualUseTools) if (n.contains(t)) return new ToolHit(t, ToolKind.DUAL_USE);
        return null;
    }

    /** Backwards-compatible: fragment of any tool kind, or null. */
    public String toolHit(String exeName) {
        ToolHit h = classifyTool(exeName);
        return h == null ? null : h.fragment();
    }

    /** Severity for a tool hit: cheat HIGH, anti-forensic MEDIUM (HIGH when recent), dual-use MEDIUM, allowed INFO. */
    public static Severity toolSeverity(ToolHit h, boolean recent) {
        return switch (h.kind()) {
            case CHEAT -> Severity.HIGH;
            case ANTI_FORENSIC -> recent ? Severity.HIGH : Severity.MEDIUM;
            case DUAL_USE -> Severity.MEDIUM;
            case ALLOWED -> Severity.INFO;
        };
    }

    public static String toolLabel(ToolHit h) {
        return switch (h.kind()) {
            case CHEAT -> "Injector / cheat tool";
            case ANTI_FORENSIC -> "Anti-forensic / cleaning tool";
            case DUAL_USE -> "Dual-use tool (process manager, can inject DLLs)";
            case ALLOWED -> "Allowed tool";
        } + " (" + h.fragment() + ")";
    }

    /** Native library extracted by a known, legitimate Java library or mod. */
    public boolean isTrustedNative(String path) {
        String p = path.toLowerCase(Locale.ROOT);
        for (String t : trustedNatives) if (p.contains(t)) return true;
        return false;
    }

    public Set<String> keywords() { return keywords; }
}
