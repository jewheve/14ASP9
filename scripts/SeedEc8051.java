// Seed an offline 8051 listing from explicitly selected CODE addresses.
// @category Firmware

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

public class SeedEc8051 extends GhidraScript {
    @Override
    protected void run() throws Exception {
        for (String seed : getScriptArgs()) {
            Address address = currentProgram.getAddressFactory().getDefaultAddressSpace()
                .getAddress(Integer.parseUnsignedInt(seed, 16));
            disassemble(address);
            Instruction instruction = getInstructionAt(address);
            if (instruction == null) {
                throw new IllegalArgumentException("No instruction at CODE:" + seed);
            }
            if (getFunctionContaining(address) == null && createFunction(address, null) == null) {
                throw new IllegalStateException("Could not seed function at CODE:" + seed);
            }
            println("EC_SEED " + address + " " + instruction);
        }
    }
}
