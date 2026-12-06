// Execute bounded original setup decisions against synthetic RAM.
//@category Verification

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class Stage56DecisionAudit extends GhidraScript {
    private static final long BUFFER = 0x1000000;
    private static final long STACK = 0x1002000;
    private static final long RETURN = 0x1003000;
    private static final long NOT_FOUND = 0x800000000000000eL;
    private static final long INVALID_PARAMETER = 0x8000000000000002L;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("expected bds, delay, raid, or pbs");
        }
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            int count = switch (args[0]) {
                case "bds" -> bds(emu);
                case "delay" -> delay(emu);
                case "raid" -> raid(emu);
                case "pbs" -> pbs(emu);
                default -> throw new IllegalArgumentException("unknown scope");
            };
            println("STAGE56_DECISIONS " + args[0] + " " + count);
        }
        finally {
            emu.dispose();
        }
    }

    private int bds(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int pcd : new int[] {0, 1, 255}) {
            for (int mode : new int[] {0, 1, 2, 255}) {
                for (int force : new int[] {0, 1, 2, 255}) {
                    emu.writeRegister("RAX", pcd);
                    emu.writeRegister("RBP", BUFFER);
                    emu.writeMemory(absolute(BUFFER + 0x69), new byte[] {(byte) mode});
                    emu.writeMemory(absolute(BUFFER + 0x142), new byte[] {(byte) force});
                    long end = stepTo(emu, 0x2b230, rva(0x2b243), rva(0x2b271));
                    require(end == rva(pcd != 0 || (mode == 1 && force == 1) ? 0x2b243 : 0x2b271),
                            "BDS RAID marker gate");
                    checked++;
                }
            }
        }
        long[] targets = {0x2c698, 0x2c693, 0x2c685, 0x2c654};
        for (int selector : new int[] {0, 1, 2, 3, 4, 255, 65535, 65537}) {
            emu.writeRegister("RBX", selector);
            emu.writeRegister("R14", 1);
            int low = selector & 0xffff;
            long end = stepTo(emu, 0x2c642, rva(targets[0]), rva(targets[1]),
                              rva(targets[2]), rva(targets[3]));
            require(end == rva(low < targets.length ? targets[low] : targets[0]), "BDS UI selector");
            checked++;
        }
        return checked;
    }

    private int delay(EmulatorHelper emu) throws Exception {
        int checked = 0;
        put64(emu, rva(0x3ce0), BUFFER);
        for (long protocol : new long[] {0, 1, NOT_FOUND}) {
            for (long read : new long[] {0, 1, NOT_FOUND}) {
                for (int value : new int[] {0, 1, 2, 255}) {
                    emu.writeRegister("RSP", STACK);
                    put64(emu, STACK + 0x138, RETURN);
                    emu.writeMemory(absolute(STACK + 0x122), new byte[] {(byte) value});
                    emu.writeMemory(absolute(BUFFER + 0x29), new byte[] {0});
                    emu.writeRegister("RAX", protocol);
                    long end = stepTo(emu, 0x962, rva(0x97b), RETURN);
                    if (protocol != 0) {
                        require(end == rva(0x97b), "Delay RAID falls back to Setup read");
                        emu.writeRegister("RAX", read);
                        stepTo(emu, 0x980, RETURN);
                    }
                    else {
                        require(end == RETURN, "Delay RAID marker shortcut");
                    }
                    int expected = protocol == 0 || (read == 0 && value == 1) ? 1 : 0;
                    require((emu.readRegister("RAX").intValue() & 0xff) == expected, "Delay result");
                    require(emu.readMemory(absolute(BUFFER + 0x29), 1)[0] == expected, "Delay state");
                    checked++;
                }
            }
        }
        return checked;
    }

    private int raid(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int mask = 0; mask < 8; mask++) {
            long input = (mask & 1) != 0 ? BUFFER : 0;
            long firstOut = (mask & 2) != 0 ? BUFFER + 0x20 : 0;
            long secondOut = (mask & 4) != 0 ? BUFFER + 0x28 : 0;
            for (long entry : new long[] {0x30a3c, 0x30a60}) {
                put64(emu, BUFFER + 0x20, 17);
                put64(emu, BUFFER + 0x28, 19);
                put64(emu, STACK, RETURN);
                emu.writeRegister("RDX", input);
                emu.writeRegister("R8", firstOut);
                emu.writeRegister("R9", secondOut);
                emu.writeRegister("RSP", STACK);
                stepTo(emu, entry, RETURN);
                boolean valid = firstOut != 0 && (entry == 0x30a3c ? secondOut != 0 : input != 0);
                require(emu.readRegister("RAX").longValue() == (valid ? NOT_FOUND : INVALID_PARAMETER),
                        "RAIDXpert2 Config Access status");
                require(get64(emu, BUFFER + 0x20) == (valid ? input : 17), "RAID Progress pointer");
                require(get64(emu, BUFFER + 0x28) == 19, "RAID Results untouched");
                checked++;
            }
        }
        for (int action : new int[] {0, 1, 2}) {
            for (int level : new int[] {0, 1, 2, 3, 4, 5, 8, 11, 13, 255}) {
                put64(emu, BUFFER, level);
                put64(emu, BUFFER + 0x28, 19);
                put64(emu, STACK, RETURN);
                put64(emu, STACK + 0x28, BUFFER);
                put64(emu, STACK + 0x30, BUFFER + 0x28);
                emu.writeRegister("RDX", action);
                emu.writeRegister("R8", 0x3416);
                emu.writeRegister("RSP", STACK);
                stepTo(emu, 0x30a84, RETURN);
                long expected = action == 2 ? 0x8000000000000003L : 0;
                require(emu.readRegister("RAX").longValue() == expected, "RAID Level Callback status");
                require(get64(emu, BUFFER) == level && get64(emu, BUFFER + 0x28) == 19,
                        "RAID Level Callback leaves value and action request untouched");
                checked++;
            }
        }
        return checked;
    }

    private int pbs(EmulatorHelper emu) throws Exception {
        long tooSmall = 0x8000000000000005L;
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND, tooSmall}) {
            for (int size : new int[] {0, 0x17f, 0x180, 0x181}) {
                emu.writeRegister("RAX", status);
                emu.writeRegister("RSP", STACK);
                put64(emu, STACK + 0x40, size);
                long end = stepTo(emu, 0x2fe44, rva(0x2fe60), rva(0x2fecb));
                require(end == rva(status == tooSmall && size == 0x180 ? 0x2fe60 : 0x2fecb),
                        "PBS probe result and size");
                checked++;
            }
        }
        for (int value : new int[] {0, 1, 9, 10, 254, 255}) {
            for (long status : new long[] {0, 1, NOT_FOUND}) {
                emu.writeMemory(absolute(BUFFER + 0x86), new byte[] {(byte) value});
                emu.writeRegister("RBX", BUFFER);
                emu.writeRegister("RDI", BUFFER + 0x200);
                emu.writeRegister("R14", 0x180);
                emu.writeRegister("RAX", status);
                long end = stepTo(emu, 0x2fea1, rva(0x2feb7), rva(0x2febc));
                require(end == rva(status == 0 ? 0x2feb7 : 0x2febc), "PBS second read status");
                if (status == 0) {
                    require(emu.readRegister("R8").longValue() == 0x180, "PBS copied byte count");
                }
                require(Byte.toUnsignedInt(emu.readMemory(absolute(BUFFER + 0x86), 1)[0]) == value,
                        "PBS read-success path does not normalize the working copy");
                checked++;

                emu.writeRegister("RAX", status);
                emu.writeMemory(absolute(BUFFER + 0x33), new byte[] {0x7f});
                stepTo(emu, 0x2fed3, rva(0x2feef));
                int expected = status < 0 || value != 255 ? value : 0;
                require(Byte.toUnsignedInt(emu.readMemory(absolute(BUFFER + 0x86), 1)[0]) == expected,
                        "PBS fallback sentinel check");
                require(emu.readMemory(absolute(BUFFER + 0x33), 1)[0] == (status < 0 ? 0x7f : 1),
                        "PBS fallback sensor setting");
                checked++;
            }
        }
        emu.writeMemory(absolute(BUFFER), new byte[0x180]);
        emu.writeRegister("RDI", BUFFER);
        emu.writeRegister("RSI", 0x180);
        // Start after the two model-specific PCD responses. The checked defaults do not use them.
        stepTo(emu, 0x2ff51, rva(0x30186));
        byte[] defaults = emu.readMemory(absolute(BUFFER), 0x180);
        require(defaults[0x04] == 4 && defaults[0x05] == 1 && defaults[0x33] == 1
                && defaults[0x45] == 0 && defaults[0x84] == 0 && defaults[0x85] == 1
                && defaults[0x86] == 0, "PBS fallback defaults");
        return checked + 1;
    }

    private long stepTo(EmulatorHelper emu, long start, long... stops) throws Exception {
        emu.writeRegister(emu.getPCRegister(), rva(start));
        for (int step = 0; step < 128; step++) {
            monitor.checkCancelled();
            long pc = emu.getExecutionAddress().getOffset();
            for (long stop : stops) {
                if (pc == stop) {
                    return pc;
                }
            }
            require(emu.step(monitor), "p-code step at " + Long.toHexString(pc) + " " + emu.getLastError());
        }
        throw new IllegalStateException("p-code instruction limit");
    }

    private long rva(long offset) {
        return currentProgram.getImageBase().add(offset).getOffset();
    }

    private Address absolute(long address) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(address);
    }

    private void put64(EmulatorHelper emu, long address, long data) {
        emu.writeMemory(absolute(address), ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
                        .putLong(data).array());
    }

    private long get64(EmulatorHelper emu, long address) {
        return ByteBuffer.wrap(emu.readMemory(absolute(address), 8)).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }
}
