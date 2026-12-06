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
            throw new IllegalArgumentException("expected a single decision scope");
        }
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            int count = switch (args[0]) {
                case "bds" -> bds(emu);
                case "delay" -> delay(emu);
                case "raid" -> raid(emu);
                case "pbs" -> pbs(emu);
                case "audio" -> audio(emu);
                case "wwan" -> wwan(emu);
                case "camera" -> camera(emu);
                case "edp" -> edp(emu);
                case "lid" -> lid(emu);
                case "d3cold" -> d3cold(emu);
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

    private int audio(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int value : new int[] {0, 1, 2, 254, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RAX", status);
                put64(emu, STACK + 0x1d8, BUFFER);
                put64(emu, STACK + 0x1d0, -1);
                putByte(emu, STACK + 0x73, value);
                long end = stepTo(emu, 0x3e4, rva(0x405), rva(0x448));
                require(end == rva(status < 0 ? 0x448 : 0x405), "audio context read status");
                require((int) get64(emu, STACK + 0x1d0) == (status < 0 ? -1 : value),
                        "audio context dword value");
                checked++;

                emu.writeRegister("RAX", status);
                put64(emu, STACK + 0x1d0, BUFFER);
                putByte(emu, STACK + 0x116, value);
                end = stepTo(emu, 0x48c, rva(0x4b9), rva(0x4bf), rva(0x4c6));
                require(end == rva(status < 0 ? 0x4c6 : value == 0 ? 0x4bf : 0x4b9),
                        "USB sideband audio predicate");
                checked++;

                emu.writeRegister("RAX", status);
                emu.writeRegister("RBX", BUFFER);
                putByte(emu, BUFFER + 0x33, 0x7f);
                putByte(emu, BUFFER + 0x86, value);
                stepTo(emu, 0x5b7, rva(0x5d3));
                require(readByte(emu, BUFFER + 0x33) == (status < 0 ? 0x7f : 1),
                        "audio fallback sensor policy");
                require(readByte(emu, BUFFER + 0x86) == (status >= 0 && value == 255 ? 0 : value),
                        "audio fallback sentinel");
                checked++;
            }
        }
        byte[] defaults = new byte[0x180];
        java.util.Arrays.fill(defaults, (byte) 0x7f);
        emu.writeMemory(absolute(BUFFER), defaults);
        emu.writeRegister("RDI", BUFFER);
        emu.writeRegister("RAX", 0x1234);
        emu.writeRegister("RBX", 0x5678);
        stepTo(emu, 0x635, rva(0x86a));
        require(readByte(emu, BUFFER + 0x33) == 1 && readByte(emu, BUFFER + 0x86) == 0
                && readByte(emu, BUFFER + 0x43) == 1 && readByte(emu, BUFFER + 0xe6) == 0,
                "audio original initializer values");
        return checked + 1;
    }

    private int wwan(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int value : new int[] {0, 1, 2, 3, 127, 128, 255}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("RAX", 0x12345678);
            put64(emu, STACK + 0x1d8, BUFFER);
            putByte(emu, STACK + 0xd5, value);
            long end = stepTo(emu, 0x718, rva(0x752), rva(0x758));
            require(end == rva(value <= 2 ? 0x752 : 0x758), "WWAN unsigned threshold");
            require((int) get64(emu, STACK + 0x1d0) == 0x12345678, "WWAN preserves query result");
            if (value <= 2) {
                require(get64(emu, STACK + 0x20) == STACK + 0x1d0, "WWAN context pointer");
            }
            checked++;
        }
        return checked;
    }

    private int camera(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int support : new int[] {0, 1, 255}) {
                for (int device : new int[] {0, 1, 0x100, 0xffff}) {
                    emu.writeRegister("RSP", STACK);
                    emu.writeRegister("RAX", status);
                    emu.writeMemory(absolute(STACK + 0x11a),
                                    new byte[] {(byte) support, (byte) device, (byte) (device >> 8)});
                    long end = stepTo(emu, 0x6ee, rva(0x712), rva(0x768), rva(0x7ac));
                    require(end == rva(status < 0 ? 0x7ac : support != 0 && device != 0 ? 0x712 : 0x768),
                            "camera byte/word gate");
                    checked++;
                }
            }
        }
        for (int value : new int[] {0, 1, 2, 11, 12, 255}) {
            emu.writeRegister("RSP", STACK);
            emu.writeRegister("R9", 0);
            putByte(emu, STACK + 0x103, value);
            long end = stepTo(emu, 0x768, rva(0x7ac), rva(0x7a3));
            require(end == rva(value == 0 ? 0x7ac : 0x7a3), "camera module event predicate");
            if (value != 0) {
                require(emu.readRegister("R8").longValue() == rva(0x7b8), "camera module event callback");
            }
            checked++;
        }
        for (int value : new int[] {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 128, 255}) {
            emu.writeRegister("RBP", BUFFER);
            putByte(emu, BUFFER + 0x23, value);
            stepTo(emu, 0x80a, rva(0x8a0));
            long expected = 0;
            if (value >= 1 && value <= 11) {
                ByteBuffer bytes = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
                bytes.put(("CAM" + value).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                expected = bytes.getLong(0);
            }
            require(emu.readRegister("RBX").longValue() == expected, "camera selector result");
            checked++;
        }
        return checked;
    }

    private int edp(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (int count : new int[] {0, 1, 2, 3, 4}) {
            for (int value : new int[] {0, 1, 2, 255}) {
                emu.writeRegister("RSP", STACK);
                put64(emu, STACK + 0x48, count);
                putByte(emu, STACK + 0x1be, value);
                emu.writeMemory(absolute(STACK + 0x58),
                                new byte[] {11,0,0,0, 22,0,0,0, 33,0,0,0, 44,0,0,0});
                stepTo(emu, 0xa07, rva(0xa56));
                boolean swap = count > 1 && value == 1;
                for (int i = 0; i < 4; i++) {
                    int expected = 11 * (swap && i == 0 ? count : swap && i == count - 1 ? 1 : i + 1);
                    require(readByte(emu, STACK + 0x58 + 4 * i) == expected, "GOP candidate order");
                }
                checked++;
            }
        }
        return checked;
    }

    private int lid(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int value : new int[] {0, 1, 2, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("RBX", status);
                putByte(emu, BUFFER + 0xf, value);
                long end = stepTo(emu, 0x417, rva(0x441), rva(0x46a));
                boolean send = status >= 0 && value != 0;
                require(end == rva(send ? 0x441 : 0x46a), "Dynamic Lid predicate");
                if (send) {
                    require(emu.readRegister("R8").longValue() == rva(0x5c0),
                            "Dynamic Lid callback pointer");
                }
                checked++;
            }
        }
        return checked;
    }

    private int d3cold(EmulatorHelper emu) throws Exception {
        int checked = 0;
        for (long status : new long[] {0, 1, NOT_FOUND}) {
            for (int value : new int[] {0, 1, 2, 127, 128, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RBP", BUFFER);
                emu.writeRegister("RAX", status);
                put64(emu, STACK + 0x30, -1);
                put64(emu, BUFFER + 0x130, BUFFER + 0x300);
                putByte(emu, BUFFER + 0x48, value);
                long end = stepTo(emu, 0x10e9, rva(0x110f), rva(0x1311));
                require(end == rva(status < 0 ? 0x1311 : 0x110f), "D3 Cold read status");
                require(get64(emu, STACK + 0x30) == (status < 0 ? -1 : (long) value << 32),
                        "D3 Cold context dword projection");
                checked++;
            }
        }
        int[] tags = {0x34584c53, 0x3344564e, 0x33444f4c, 0x33444453, 0x55555555};
        int[] offsets = {4, 0x50, 0x54, 0x58};
        for (int i = 0; i < tags.length; i++) {
            for (int value : new int[] {0, 1, 2, 128, 255}) {
                emu.writeRegister("RSP", STACK);
                emu.writeRegister("RBP", STACK + 0x100);
                put64(emu, STACK + 0x230, BUFFER + 0x200);
                putByte(emu, STACK + 0x10e, value);
                putByte(emu, STACK + 0x185, value ^ 0x5a);
                putByte(emu, STACK + 0x186, value ^ 0xa5);
                stepTo(emu, 0x12c4, rva(0x1304));
                require((int) get64(emu, STACK + 0x80) == value, "NVMe D3 Cold context");
                require((int) get64(emu, STACK + 0x84) == (value ^ 0x5a), "LOM D3 Cold context");
                require((int) get64(emu, STACK + 0x88) == (value ^ 0xa5), "SD D3 Cold context");
                require(get64(emu, STACK + 0x20) == STACK + 0x30, "D3 Cold callback context pointer");
                require(emu.readRegister("R9").longValue() == rva(0x131c), "D3 Cold callback entry");
                checked++;
                for (int kind : new int[] {7, 8}) {
                    emu.writeRegister("RSP", STACK);
                    put64(emu, STACK, RETURN);
                    put64(emu, BUFFER + 0x100, tags[i]);
                    putByte(emu, BUFFER + 0xff, kind);
                    putByte(emu, BUFFER + 0x105, 0x37);
                    for (int offset : offsets) {
                        emu.writeMemory(absolute(BUFFER + offset), new byte[] {0, 0, 0, 0});
                    }
                    if (i < offsets.length) {
                        putByte(emu, BUFFER + offsets[i], value);
                    }
                    emu.writeRegister("RDX", BUFFER + 0x100);
                    emu.writeRegister("R8", BUFFER);
                    stepTo(emu, 0x131c, RETURN);
                    int expected = i < offsets.length && kind == 8 && value != 0 ? value : 0x37;
                    require(readByte(emu, BUFFER + 0x105) == expected, "D3 Cold callback tag result");
                    checked++;
                }
            }
        }
        return checked;
    }

    private void putByte(EmulatorHelper emu, long address, int value) {
        emu.writeMemory(absolute(address), new byte[] {(byte) value});
    }

    private int readByte(EmulatorHelper emu, long address) {
        return Byte.toUnsignedInt(emu.readMemory(absolute(address), 1)[0]);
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
