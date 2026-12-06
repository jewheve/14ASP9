import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.io.BufferedWriter;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/** Export raw x86 p-code for independently selected PE RVA windows. Keep the output local. */
public final class SetupPcodeExport extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("output path and half-open RVA windows required");
        }
        int width = currentProgram.getDefaultPointerSize();
        if (!currentProgram.getLanguage().getProcessor().toString().equals("x86") ||
                (width != 4 && width != 8)) {
            throw new IllegalArgumentException("requires a 32- or 64-bit x86 PE");
        }
        Register sp = currentProgram.getRegister(width == 8 ? "RSP" : "ESP");
        Register result = currentProgram.getRegister(width == 8 ? "RAX" : "EAX");
        Address base = currentProgram.getImageBase();
        boolean anchored = args[1].equals("--anchor-dir") && args.length == 3;
        Path output = Path.of(args[0]);
        if (anchored) {
            String name = currentProgram.getName();
            if (!name.matches("[a-f0-9]{64}\\.efi")) {
                throw new IllegalArgumentException("expected a digest-named PE");
            }
            output = output.resolve(name + ".pcode");
        }
        try (BufferedWriter file = Files.newBufferedWriter(output);
                PrintWriter out = new PrintWriter(file)) {
            out.printf("image\t%x\t%d\t%s\t%s", base.getOffset(), width,
                register(sp), register(result));
            for (String name : width == 8 ? new String[] {"RCX", "RDX", "R8", "R9"}
                    : new String[] {"ECX", "EDX"}) {
                out.print("\t" + register(currentProgram.getRegister(name)));
            }
            out.println();
            out.print("preserved\t" + register(currentProgram.getRegister(width == 8 ? "RBP" : "EBP")));
            String[] saved = width == 8
                ? new String[] {"RBX", "RSI", "RDI", "R12", "R13", "R14", "R15"}
                : new String[] {"EBX", "ESI", "EDI"};
            for (String name : saved) {
                out.print("\t" + register(currentProgram.getRegister(name)));
            }
            out.println();
            if (anchored) {
                exportAnchors(out, Path.of(args[2]), base);
            }
            for (int i = 1; !anchored && i < args.length; i++) {
                String[] range = args[i].split(":", -1);
                long start = Long.parseUnsignedLong(range[0], 16);
                long end = Long.parseUnsignedLong(range[1], 16);
                if (start >= end) {
                    throw new IllegalArgumentException("invalid half-open window " + args[i]);
                }
                for (long rva = start; rva < end;) {
                    monitor.checkCancelled();
                    Address address = base.add(rva);
                    Instruction ins = getInstructionAt(address);
                    if (ins == null) {
                        disassemble(address);
                        ins = getInstructionAt(address);
                    }
                    if (ins == null || rva + ins.getLength() > end) {
                        throw new IllegalArgumentException("incomplete decode at RVA " + Long.toHexString(rva));
                    }
                    writeInstruction(out, rva, ins);
                    rva += ins.getLength();
                }
            }
            if (out.checkError()) {
                throw new java.io.IOException("unable to write p-code export");
            }
        }
    }

    private void exportAnchors(PrintWriter out, Path anchors, Address base) throws Exception {
        String program = currentProgram.getName();
        Path input = anchors.resolve(program + ".tsv");
        Map<Address, Instruction> selected = new TreeMap<>();
        var functions = new TreeSet<Address>();
        var functionRows = new TreeMap<Address, Function>();
        Path summary = anchors.resolve(program + ".entries.tsv");
        try (PrintWriter entries = new PrintWriter(Files.newBufferedWriter(summary))) {
            for (String row : Files.readAllLines(input)) {
                monitor.checkCancelled();
                long rva = Long.parseUnsignedLong(row, 16);
                Address address = base.add(rva);
                Instruction instruction = getInstructionAt(address);
                if (instruction == null) {
                    entries.printf("%x\tmissing_instruction%n", rva);
                    continue;
                }
                Function function = getFunctionContaining(address);
                if (function == null || function.getBody().getNumAddresses() > 8192) {
                    entries.printf("%x\t%s%n", rva, function == null ? "missing_function" : "large_function");
                    continue;
                }
                Address entry = function.getEntryPoint();
                entries.printf("%x\t%x%n", rva, entry.subtract(base));
                if (functions.add(entry)) {
                    functionRows.put(entry, function);
                    var instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
                    while (instructions.hasNext()) {
                        monitor.checkCancelled();
                        Instruction member = instructions.next();
                        selected.put(member.getAddress(), member);
                    }
                }
            }
            if (entries.checkError()) throw new java.io.IOException("unable to write anchor results");
        }
        try (PrintWriter names = new PrintWriter(Files.newBufferedWriter(
                anchors.resolve(program + ".functions.tsv")))) {
            for (var row : functionRows.entrySet()) {
                String name = row.getValue().getName().replace('\t', ' ').replace('\n', ' ');
                names.printf("%x\t%s\t%d%n", row.getKey().subtract(base), name,
                    row.getValue().getBody().getNumAddresses());
            }
            if (names.checkError()) throw new java.io.IOException("unable to write function index");
        }
        for (var row : selected.entrySet()) {
            writeInstruction(out, row.getKey().subtract(base), row.getValue());
        }
    }

    private static void writeInstruction(PrintWriter out, long rva, Instruction ins) {
        out.printf("ins\t%x\t%d%n", rva, ins.getLength());
        for (PcodeOp op : ins.getPcode()) {
            out.printf("%s\t%s", op.getMnemonic(), token(op.getOutput()));
            for (Varnode input : op.getInputs()) {
                out.print("\t" + token(input));
            }
            out.println();
        }
    }

    private static String register(Register reg) {
        return token(new Varnode(reg.getAddress(), reg.getMinimumByteSize()));
    }

    private static String token(Varnode varnode) {
        if (varnode == null) return "-";
        return String.format("%s:%x:%d", varnode.getAddress().getAddressSpace().getName(),
            varnode.getOffset(), varnode.getSize());
    }
}
