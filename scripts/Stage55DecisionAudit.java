// Stage 55. Execute bounded original instruction slices with synthetic memory.
//@category Verification

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class Stage55DecisionAudit extends GhidraScript {
    private static final long STACK = 0x1000000;
    private static final long KEY = 0x1001000;
    private static final long INSTANCE = 0x1002000;
    private static final long RETURN = 0x1003000;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("expected monitor, bds, or aod");
        }
        int checked;
        switch (args[0]) {
            case "monitor": checked = monitorKeys(); break;
            case "bds": checked = bdsActions(); break;
            case "aod": checked = aodThermal(); break;
            default: throw new IllegalArgumentException("unexpected test scope");
        }
        println("STAGE55_DECISIONS " + args[0] + " " + checked);
    }

    private int monitorKeys() throws Exception {
        int[][] keys = {{0x0b, 1}, {0x0c, 2}, {0x14, 8}, {0x16, 16}, {0x17, 32}};
        int checked = 0;
        for (int[] key : keys) {
            for (int valid : new int[] {0, 0x80000000}) {
                EmulatorHelper emu = new EmulatorHelper(currentProgram);
                try {
                    put64(emu, rva(0x2440), INSTANCE);
                    put64(emu, absolute(INSTANCE + 0x18), rva(0x2060).getOffset());
                    emu.writeMemory(absolute(INSTANCE + 0x20), new byte[4]);
                    emu.writeMemory(absolute(STACK - 0x100), new byte[0x140]);
                    put64(emu, absolute(STACK), RETURN);
                    ByteBuffer data = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN);
                    data.putShort((short) key[0]).putShort((short) 0).putInt(valid);
                    emu.writeMemory(absolute(KEY), data.array());
                    emu.writeRegister("RCX", KEY);
                    emu.writeRegister("RSP", STACK);
                    for (String register : new String[] {"R8", "R10", "RBX", "RBP", "RSI", "RDI"}) {
                        emu.writeRegister(register, 0);
                    }
                    stepTo(emu, 0x9ac, RETURN);
                    byte[] output = emu.readMemory(absolute(INSTANCE + 0x20), 4);
                    int mask = ByteBuffer.wrap(output).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    require(mask == (valid == 0 ? 0 : key[1]), "MonitorKey bitmap");
                    checked++;
                }
                finally {
                    emu.dispose();
                }
            }
        }
        return checked;
    }

    private int bdsActions() throws Exception {
        int[] edgeMasks = {0x400, 0x80000000, 0xffff, 0xffffffff};
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            for (int i = 0; i < 64 + edgeMasks.length; i++) {
                int mask = i < 64 ? i : edgeMasks[i - 64];
                emu.writeRegister("RSI", 0);
                emu.writeRegister("RDI", Integer.toUnsignedLong(mask));
                long end = stepTo(emu, 0x225bd, rva(0x22602).getOffset(), rva(0x2265d).getOffset());
                int action = end == rva(0x22602).getOffset()
                    ? emu.readRegister("RAX").intValue() & 0xff : 0;
                int expected = (mask & 2) != 0 ? 1 : (mask & 8) != 0 ? 3 : (mask & 16) != 0 ? 2 : 0;
                require(action == expected, "BDS action table");
            }
        }
        finally {
            emu.dispose();
        }
        return 64 + edgeMasks.length;
    }

    private int aodThermal() throws Exception {
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        int checked = 0;
        try {
            for (int mode = 0; mode < 4; mode++) {
                for (int control = 0; control < 3; control++) {
                    for (int limit : new int[] {0, 75, 255}) {
                        emu.writeMemory(absolute(INSTANCE + 0x94), new byte[] {(byte) mode});
                        emu.writeMemory(absolute(INSTANCE + 0xba), new byte[] {(byte) control, (byte) limit});
                        emu.writeRegister("EDI", INSTANCE);
                        emu.writeRegister("EBX", 2);
                        long end = stepTo(emu, 0x1117, rva(0x1131).getOffset(),
                                          rva(0x1149).getOffset(), rva(0x119f).getOffset());
                        long expected = mode != 2 ? 0x119f : control != 1 ? 0x1149 : 0x1131;
                        require(end == rva(expected).getOffset(), "AOD thermal branch");
                        if (expected == 0x1131) {
                            require(emu.readRegister("ESI").intValue() == limit, "AOD thermal payload width");
                        }
                        checked++;
                    }
                }
            }
        }
        finally {
            emu.dispose();
        }
        return checked;
    }

    private long stepTo(EmulatorHelper emu, long start, long... stops) throws Exception {
        emu.writeRegister(emu.getPCRegister(), rva(start).getOffset());
        for (int i = 0; i < 2048; i++) {
            monitor.checkCancelled();
            long pc = emu.getExecutionAddress().getOffset();
            for (long stop : stops) {
                if (pc == stop) {
                    return pc;
                }
            }
            if (!emu.step(monitor)) {
                throw new IllegalStateException("emulation stopped at " + Long.toHexString(pc)
                                                + " " + emu.getLastError());
            }
        }
        throw new IllegalStateException("instruction limit exceeded at " + emu.getExecutionAddress());
    }

    private Address rva(long offset) {
        return currentProgram.getImageBase().add(offset);
    }

    private Address absolute(long address) {
        return currentProgram.getImageBase().getAddressSpace().getAddress(address);
    }

    private void put64(EmulatorHelper emu, Address address, long value) {
        emu.writeMemory(address, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array());
    }

    private void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }
}
