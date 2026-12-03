// Audit bounded consumer slices in containing functions. No decompiler text exported.
// @category Firmware
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.InstructionIterator;
import java.util.ArrayList;
import java.util.List;
public class PpiConsumerAudit extends GhidraScript {
    @Override public void run() throws Exception {
        DecompInterface d = new DecompInterface();
        try {
            if (!d.openProgram(currentProgram)) throw new IllegalStateException("decompiler unavailable");
            for (String arg : getScriptArgs()) {
                String[] span = arg.split(":");
                Address start = toAddr(Long.parseUnsignedLong(span[0],16));
                Address end = toAddr(Long.parseUnsignedLong(span[1],16));
                Function f = getFunctionContaining(start);
                if (f == null) throw new IllegalStateException("missing containing function");
                List<String> starts = new ArrayList<>();
                InstructionIterator iter = currentProgram.getListing().getInstructions(f.getBody(),true);
                while (iter.hasNext()) {
                    Address a = iter.next().getAddress();
                    if (a.compareTo(start)>=0 && a.compareTo(end)<0) starts.add(Long.toHexString(a.getOffset()));
                }
                DecompileResults r = d.decompileFunction(f,60,monitor);
                println("PPI_AUDIT\t"+arg+"\t"+Long.toHexString(f.getEntryPoint().getOffset())+"\t"+
                        (r.decompileCompleted() && r.getDecompiledFunction()!=null?"decompiled":"unavailable")+"\t"+String.join(",",starts));
            }
        } finally { d.dispose(); }
    }
}
