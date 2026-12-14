package dev.acdetect.testagent;

import com.sun.tools.attach.VirtualMachine;
import com.sun.tools.attach.VirtualMachineDescriptor;

import java.io.File;

/**
 * Test helper: dynamically loads this jar (the no-op agent) into a JVM you own, to simulate
 * a runtime injection.   java -jar acdetect-test-agent.jar <pid> [thread,redefine]
 * Without arguments it lists JVMs.
 */
public final class Attach {
    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.out.println("usage: java -jar acdetect-test-agent.jar <pid> [thread,redefine]\nRunning JVMs:");
            for (VirtualMachineDescriptor d : VirtualMachine.list()) System.out.println("  " + d.id() + "  " + d.displayName());
            return;
        }
        String jar = new File(Attach.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getAbsolutePath();
        VirtualMachine vm = VirtualMachine.attach(args[0]);
        try {
            vm.loadAgent(jar, args.length > 1 ? args[1] : "");
            System.out.println("No-op test agent loaded into " + args[0] + " from " + jar);
        } finally {
            vm.detach();
        }
    }
}
