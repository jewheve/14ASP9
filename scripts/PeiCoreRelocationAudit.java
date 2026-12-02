// Read-only import audit of the ordinary post-copy PHIT and allocation HOB path.
// @category Firmware
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.util.ArrayList;

public class PeiCoreRelocationAudit extends GhidraScript {
    @Override public void run() throws Exception {
        Address table = toAddr(0x09b06870L), get = toAddr(0x09b04317L);
        byte[] magic = new byte[8];
        currentProgram.getMemory().getBytes(table, magic);
        if (!java.util.Arrays.equals(magic, "PEI SERV".getBytes(java.nio.charset.StandardCharsets.US_ASCII)) ||
            Integer.toUnsignedLong(currentProgram.getMemory().getInt(table.add(0x30))) != get.getOffset())
            throw new IllegalStateException("unexpected service table");
        if (getFunctionAt(get) == null) {
            if (getFunctionContaining(get) != null) throw new IllegalStateException("conflicting function");
            disassemble(get);
            if (createFunction(get,null) == null) throw new IllegalStateException("service discovery failed");
            println("RELOC_SEED\t"+Long.toHexString(get.getOffset()));
        }
        DecompInterface d = new DecompInterface();
        try {
            if (!d.openProgram(currentProgram)) throw new IllegalStateException("decompiler open failed");
            for (long value : new long[]{0x09b0325bL,0x09b051beL,0x09b051e7L,0x09b04317L}) {
                Function f = getFunctionAt(toAddr(value));
                if (f == null) { println("APOB_AUDIT\t"+Long.toHexString(value)+"\tmissing\t-"); continue; }
                ArrayList<String> starts = new ArrayList<>();
                InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
                while(it.hasNext()) starts.add(Long.toHexString(it.next().getAddress().getOffset()));
                boolean ok = d.decompileFunction(f,60,monitor).decompileCompleted();
                println("APOB_AUDIT\t"+Long.toHexString(value)+"\t"+(ok?"decompiled":"unavailable")+"\t"+String.join(",",starts));
            }
            Address start=toAddr(0x09b01845L), stop=toAddr(0x09b018c6L);
            Function f=getFunctionContaining(start);
            if(f==null) throw new IllegalStateException("missing containing function");
            ArrayList<String> starts=new ArrayList<>();
            InstructionIterator it=currentProgram.getListing().getInstructions(new AddressSet(start,stop.subtract(1)),true);
            while(it.hasNext()) {
                Instruction ins=it.next();
                if(!f.getBody().contains(ins.getAddress())) throw new IllegalStateException("slice leaves function");
                starts.add(Long.toHexString(ins.getAddress().getOffset()));
            }
            println("RELOC_SLICE\t"+Long.toHexString(f.getEntryPoint().getOffset())+"\t"+d.decompileFunction(f,90,monitor).decompileCompleted()+"\t"+String.join(",",starts));
        } finally {d.dispose();}
    }
}
