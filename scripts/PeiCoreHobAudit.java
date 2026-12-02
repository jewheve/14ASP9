// Read-only analysis of two table-backed PEI Core ordinary memory services.
// @category Firmware
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.InstructionIterator;
import java.util.ArrayList;
import java.util.List;

public class PeiCoreHobAudit extends GhidraScript {
    @Override public void run() throws Exception {
        Address table = toAddr(0x09b06870L);
        byte[] magic = new byte[8];
        currentProgram.getMemory().getBytes(table, magic);
        if (!java.util.Arrays.equals(magic, "PEI SERV".getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
            throw new IllegalStateException("unexpected table signature");
        }
        long[] entries = {0x09b04317L, 0x09b04327L};
        for (int i = 0; i < entries.length; ++i) {
            int pointer = currentProgram.getMemory().getInt(table.add(0x30 + 4*i));
            if (Integer.toUnsignedLong(pointer) != entries[i])
                throw new IllegalStateException("unexpected service pointer");
            Address entry = toAddr(entries[i]);
            if (getFunctionAt(entry) == null) {
                if (getFunctionContaining(entry) != null)
                    throw new IllegalStateException("conflicting discovered function");
                disassemble(entry);
                if (createFunction(entry, null) == null)
                    throw new IllegalStateException("table-backed function discovery failed");
                println("APOB_SEED\t" + Long.toHexString(entries[i]));
            }
        }
        DecompInterface d = new DecompInterface();
        try {
            if (!d.openProgram(currentProgram)) throw new IllegalStateException("decompiler open failed");
            for (long value : entries) {
                Function f = getFunctionAt(toAddr(value));
                List<String> starts = new ArrayList<>();
                InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
                while (it.hasNext()) starts.add(Long.toHexString(it.next().getAddress().getOffset()));
                DecompileResults result = d.decompileFunction(f, 60, monitor);
                String status = result.decompileCompleted() && result.getDecompiledFunction() != null ? "decompiled" : "unavailable";
                println("APOB_AUDIT\t" + Long.toHexString(value) + "\t" + status + "\t" + String.join(",", starts));
            }
        } finally { d.dispose(); }
    }
}
