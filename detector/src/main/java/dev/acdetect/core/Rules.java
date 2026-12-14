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
        if (name == null) return null;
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

    /** Injector / anti-forensic tool fragment contained in an executable name, or null. */
    public String toolHit(String exeName) {
        String n = exeName.toLowerCase(Locale.ROOT);
        for (String t : tools) if (n.contains(t)) return t;
        return null;
    }

    public Set<String> keywords() { return keywords; }
}
