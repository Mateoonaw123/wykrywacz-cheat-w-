package dev.acdetect.testagent;

import java.io.InputStream;
import java.lang.instrument.ClassDefinition;
import java.lang.instrument.Instrumentation;

/**
 * HARMLESS test agent. It only gets itself into the JVM so the detector has something to find.
 * It does not read, change or hook any game logic.
 *
 * Agent options (comma separated):
 *   (none)     load and do nothing
 *   thread     also start an idle daemon thread "acdetect-test-agent-idle" (sleeps forever)
 *   redefine   redefine the agent's own Marker class with its ORIGINAL bytes (no behaviour change),
 *              which produces a "Classes redefined" JVM event for the detector to see
 */
public final class NoopAgent {
    private NoopAgent() {}

    public static void premain(String args, Instrumentation inst) { run("premain", args, inst); }

    public static void agentmain(String args, Instrumentation inst) { run("agentmain", args, inst); }

    private static void run(String how, String args, Instrumentation inst) {
        String opts = args == null ? "" : args;
        System.err.println("[acdetect-test-agent] loaded via " + how + " (options: '" + opts + "') - doing nothing.");
        Marker.touch();
        if (opts.contains("thread")) {
            Thread t = new Thread(() -> {
                while (true) {
                    try { Thread.sleep(Long.MAX_VALUE); } catch (InterruptedException e) { return; }
                }
            }, "acdetect-test-agent-idle");
            t.setDaemon(true);
            t.start();
        }
        if (opts.contains("redefine") && inst.isRedefineClassesSupported()) {
            try (InputStream in = NoopAgent.class.getResourceAsStream("/dev/acdetect/testagent/Marker.class")) {
                byte[] original = in.readAllBytes();
                inst.redefineClasses(new ClassDefinition(Marker.class, original));
                System.err.println("[acdetect-test-agent] Marker redefined with identical bytes.");
            } catch (Exception e) {
                System.err.println("[acdetect-test-agent] redefine failed: " + e);
            }
        }
    }
}
