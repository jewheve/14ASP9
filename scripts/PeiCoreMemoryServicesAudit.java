// Read-only import audit for the table-backed PeiCore ordinary allocation path.
// @category Firmware
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import java.util.ArrayList;

public class PeiCoreMemoryServicesAudit extends GhidraScript {
    @Override public void run() throws Exception {
        Address table=toAddr(0x09b06870L);
        byte[] magic=new byte[8];
        currentProgram.getMemory().getBytes(table,magic);
        if(!java.util.Arrays.equals(magic,"PEI SERV".getBytes(java.nio.charset.StandardCharsets.US_ASCII)))
            throw new IllegalStateException("wrong service table");
        for(long[] pair:new long[][]{{0x30,0x09b04317L},{0x34,0x09b04327L},{0x48,0x09b035c5L},{0x84,0x09b0372cL},{0x4c,0x09b03831L}}) {
            if(Integer.toUnsignedLong(currentProgram.getMemory().getInt(table.add(pair[0])))!=pair[1])
                throw new IllegalStateException("service table pointer mismatch");
        }
        DecompInterface d=new DecompInterface();
        try {
            if(!d.openProgram(currentProgram)) throw new IllegalStateException("decompiler open failed");
            for(String arg:getScriptArgs()) {
                long value=Long.parseUnsignedLong(arg,16);
                Address entry=toAddr(value);
                if(getFunctionAt(entry)==null && (value==0x09b04317L || value==0x09b04327L || value==0x09b035c5L || value==0x09b0372cL || value==0x09b03831L)) {
                    if(getFunctionContaining(entry)!=null) throw new IllegalStateException("conflicting service function");
                    disassemble(entry);
                    if(createFunction(entry,null)==null) throw new IllegalStateException("service discovery failed");
                    println("ALLOC_SEED\t"+Long.toHexString(value));
                }
                Function f=getFunctionAt(entry);
                if(f==null) {println("APOB_AUDIT\t"+arg+"\tmissing\t-");continue;}
                ArrayList<String> starts=new ArrayList<>();
                InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
                while(it.hasNext()) starts.add(Long.toHexString(it.next().getAddress().getOffset()));
                boolean ok=d.decompileFunction(f,60,monitor).decompileCompleted();
                println("APOB_AUDIT\t"+arg+"\t"+(ok?"decompiled":"unavailable")+"\t"+String.join(",",starts));
            }
        } finally {d.dispose();}
    }
}
