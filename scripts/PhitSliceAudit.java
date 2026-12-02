// Compare the initial PHIT slice in a transient read-only Ghidra import.
// @category Firmware
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.util.ArrayList;
public class PhitSliceAudit extends GhidraScript {
    @Override public void run() throws Exception {
        Address start = toAddr(0x09b019afL), stop = toAddr(0x09b01a35L);
        Function f = getFunctionContaining(start);
        if (f == null) throw new IllegalStateException("No containing function");
        ArrayList<String> starts = new ArrayList<>();
        InstructionIterator it = currentProgram.getListing().getInstructions(new AddressSet(start, stop.subtract(1)), true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            if (!f.getBody().contains(ins.getAddress())) throw new IllegalStateException("Slice leaves function");
            starts.add(Long.toHexString(ins.getAddress().getOffset()));
        }
        DecompInterface d = new DecompInterface();
        try {
            if (!d.openProgram(currentProgram)) throw new IllegalStateException("Open failed");
            boolean done = d.decompileFunction(f, 90, monitor).decompileCompleted();
            println("PHIT_AUDIT\t" + Long.toHexString(f.getEntryPoint().getOffset()) + "\t" + done + "\t" + String.join(",", starts));
        } finally { d.dispose(); }
    }
}
