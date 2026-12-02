// Offline function-boundary and native decompiler availability check.
// Outputs only inferred function addresses, instruction starts, and status.
// No proprietary decompiler text or original instruction bytes are written.
// @category Firmware

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.InstructionIterator;
import java.util.ArrayList;
import java.util.List;

public class ApobWriterAudit extends GhidraScript {
    @Override public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("native decompiler open failed");
            }
            for (String arg : getScriptArgs()) {
                Address entry = toAddr(Long.parseUnsignedLong(arg, 16));
                Function function = getFunctionAt(entry);
                if (function == null) {
                    println("APOB_AUDIT\t" + arg + "\tmissing\t-");
                    continue;
                }
                List<String> starts = new ArrayList<>();
                InstructionIterator instructions = currentProgram.getListing()
                    .getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    starts.add(Long.toHexString(instructions.next().getAddress().getOffset()));
                }
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                String status = result.decompileCompleted() && result.getDecompiledFunction() != null
                    ? "decompiled" : "unavailable";
                println("APOB_AUDIT\t" + arg + "\t" + status + "\t" + String.join(",", starts));
            }
        } finally {
            decompiler.dispose();
        }
    }
}
