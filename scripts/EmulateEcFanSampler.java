// Check the pinned IT557x sampling routine with synthetic tachometer inputs.
// @category Firmware

import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;

import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Random;

public class EmulateEcFanSampler extends GhidraScript {
    private static final String VIEW_SHA =
        "4164920af112983bc12e608518830fd0b18b1611171c693a921debf5593c385d";
    private static final int ENTRY = 0x94be;
    private static final int RETURN = 0xffff;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Pass a local TSV output filename");
        }
        AddressSpace code = currentProgram.getAddressFactory().getDefaultAddressSpace();
        byte[] view = new byte[65536];
        if (!code.getName().equals("CODE") ||
            currentProgram.getMemory().getBytes(code.getAddress(0), view) != view.length ||
            !HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(view)).equals(VIEW_SHA)) {
            throw new IllegalArgumentException("Expected the pinned common + bank 1 view");
        }
        AddressSpace internal = currentProgram.getAddressFactory().getAddressSpace("INTMEM");
        AddressSpace external = currentProgram.getAddressFactory().getAddressSpace("EXTMEM");
        reportCarryProbe(code, "SUBB", 0x94);
        reportCarryProbe(code, "ADDC", 0x34);
        int[] edges = {0, 1, 2, 16, 31, 32, 33, 34, 127, 128, 214, 215, 216, 217, 255,
            256, 257, 1024, 32767, 32768, 65534, 65535};
        try (BufferedWriter rows = Files.newBufferedWriter(Path.of(args[0]),
            StandardOpenOption.CREATE_NEW)) {
            rows.write("counter_a\tcounter_b\tword_a\tword_b\n");
            for (int a : edges) {
                for (int b : edges) {
                    sample(rows, internal, external, a, b);
                }
            }
            Random random = new Random(0x557L);
            for (int i = 0; i < 128; i++) {
                sample(rows, internal, external, random.nextInt(65536), random.nextInt(65536));
            }
        }
    }

    private void sample(BufferedWriter rows, AddressSpace internal, AddressSpace external,
                        int a, int b) throws Exception {
        monitor.checkCancelled();
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            emu.writeRegister(emu.getPCRegister(), ENTRY);
            emu.writeRegister("PSW", 0);
            emu.writeRegister("SP", 0xc2);
            emu.writeMemory(internal.getAddress(0xc1), new byte[] {(byte)RETURN, (byte)(RETURN >> 8)});
            emu.writeMemory(external.getAddress(0x181e),
                new byte[] {(byte)a, (byte)(a >> 8), (byte)b, (byte)(b >> 8)});
            emu.writeMemory(external.getAddress(0x8700), new byte[] {1, 2, 3, 4});
            for (int step = 0; step < 2000; step++) {
                Address pc = emu.getExecutionAddress();
                if (pc.getOffset() == RETURN) {
                    byte[] words = emu.readMemory(external.getAddress(0x8700), 4);
                    rows.write(String.format("%d\t%d\t%d\t%d\n", a, b, word(words, 0), word(words, 2)));
                    return;
                }
                if (!emu.step(monitor)) {
                    throw new IllegalStateException("Emulation stopped at " + pc + ": " + emu.getLastError());
                }
            }
            throw new IllegalStateException("Instruction limit exceeded");
        }
        finally {
            emu.dispose();
        }
    }

    private void reportCarryProbe(AddressSpace code, String name, int opcode) throws Exception {
        EmulatorHelper emu = new EmulatorHelper(currentProgram);
        try {
            // Synthetic instruction goes only into the emulator's private CODE view.
            emu.writeMemory(code.getAddress(0xfff0), new byte[] {(byte)opcode, (byte)0xff});
            emu.writeRegister(emu.getPCRegister(), 0xfff0);
            emu.writeRegister("ACC", 0);
            emu.writeRegister("PSW", 0x80);
            if (!emu.step(monitor)) {
                throw new IllegalStateException("Flag probe failed: " + emu.getLastError());
            }
            println("FLAG_PROBE " + name + " ACC=" + emu.readRegister("ACC").intValue()
                + " CY=" + ((emu.readRegister("PSW").intValue() >> 7) & 1));
        }
        finally {
            emu.dispose();
        }
    }

    private static int word(byte[] bytes, int offset) {
        return (Byte.toUnsignedInt(bytes[offset]) << 8) | Byte.toUnsignedInt(bytes[offset + 1]);
    }
}
