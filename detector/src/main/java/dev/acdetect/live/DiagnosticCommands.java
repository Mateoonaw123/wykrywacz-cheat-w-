package dev.acdetect.live;

import javax.management.MBeanServerConnection;
import javax.management.ObjectName;

/**
 * Thin wrapper around the HotSpot DiagnosticCommand MBean - the same thing jcmd uses,
 * but over the JMX connection we already opened (no extra agent is loaded into the game).
 */
final class DiagnosticCommands {
    private final MBeanServerConnection conn;
    private final ObjectName name;

    DiagnosticCommands(MBeanServerConnection conn) throws Exception {
        this.conn = conn;
        this.name = new ObjectName("com.sun.management:type=DiagnosticCommand");
    }

    /** @param op MBean operation, e.g. "vmClassloaders" for "VM.classloaders". */
    String run(String op, String... args) throws Exception {
        Object r = conn.invoke(name, op, new Object[]{args}, new String[]{String[].class.getName()});
        return r == null ? "" : r.toString();
    }
}
