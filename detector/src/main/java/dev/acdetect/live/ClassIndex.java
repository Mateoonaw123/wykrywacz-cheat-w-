package dev.acdetect.live;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Names of every class that legitimately ships with the game: everything on the target JVM's class path
 * (client jar - including obfuscated default-package classes - and its libraries) and, separately,
 * everything in the game directory's mods folder (including Fabric jar-in-jar libraries).
 * A loaded class found in neither set did not come from any file the game was started with.
 */
final class ClassIndex {
    final Set<String> classpath = new HashSet<>();
    final Set<String> mods = new HashSet<>();
    int jars;

    static ClassIndex build(String javaClassPath, java.util.List<Path> modPaths) { return build(javaClassPath, modPaths, null); }

    /** @param userDir the target JVM's working directory - relative class path entries are resolved against it */
    static ClassIndex build(String javaClassPath, java.util.List<Path> modPaths, String userDir) {
        ClassIndex idx = new ClassIndex();
        if (javaClassPath != null) {
            for (String e : javaClassPath.split(java.io.File.pathSeparator)) {
                if (e.isBlank()) continue;
                Path p = Paths.get(e);
                if (!p.isAbsolute() && userDir != null) p = Paths.get(userDir).resolve(p);
                if (Files.isDirectory(p)) idx.indexDir(p, idx.classpath);
                else if (e.toLowerCase().endsWith(".jar")) idx.indexJar(p, idx.classpath);
            }
        }
        for (Path mods : modPaths) {
            if (Files.isRegularFile(mods)) { idx.indexJar(mods, idx.mods); continue; }
            if (!Files.isDirectory(mods)) continue;
            try (Stream<Path> s = Files.walk(mods, 3)) {
                s.filter(f -> f.toString().toLowerCase().endsWith(".jar")).forEach(f -> idx.indexJar(f, idx.mods));
            } catch (IOException ignored) { }
        }
        return idx;
    }

    /** Strips JVM-generated suffixes: "abc$$Lambda/0x123" -> "abc", "x (hidden)" -> "x". */
    static String normalize(String cls) {
        String c = cls.replace(" (hidden)", "");
        int i = c.indexOf("/0x");
        if (i > 0) c = c.substring(0, i);
        i = c.indexOf("$$");
        if (i > 0) c = c.substring(0, i);
        return c;
    }

    boolean onClasspath(String cls) { return classpath.contains(normalize(cls)); }

    boolean known(String cls) {
        String n = normalize(cls);
        return classpath.contains(n) || mods.contains(n);
    }

    private void indexJar(Path jar, Set<String> into) {
        try (ZipFile zf = new ZipFile(jar.toFile())) {
            jars++;
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (n.endsWith(".class")) add(n, into);
                else if (n.endsWith(".jar") && n.startsWith("META-INF/jars/")) {
                    try (InputStream in = zf.getInputStream(e); ZipInputStream nested = new ZipInputStream(in)) {
                        ZipEntry ne;
                        while ((ne = nested.getNextEntry()) != null) if (ne.getName().endsWith(".class")) add(ne.getName(), into);
                    } catch (IOException ignored) { }
                }
            }
        } catch (IOException ignored) {
            // unreadable jar: its classes simply stay "unknown"
        }
    }

    private void indexDir(Path dir, Set<String> into) {
        try (Stream<Path> s = Files.walk(dir)) {
            s.filter(f -> f.toString().endsWith(".class"))
             .forEach(f -> add(dir.relativize(f).toString().replace('\\', '/'), into));
        } catch (IOException ignored) { }
    }

    private static void add(String entry, Set<String> into) {
        String n = entry.substring(0, entry.length() - 6);
        if (n.startsWith("META-INF/versions/")) {
            int i = n.indexOf('/', "META-INF/versions/".length());
            if (i > 0) n = n.substring(i + 1);
        }
        if (n.endsWith("module-info") || n.endsWith("package-info")) return;
        into.add(n.replace('/', '.'));
    }
}
