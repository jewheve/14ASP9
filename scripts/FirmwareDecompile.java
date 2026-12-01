// Export Ghidra analysis of pre-extracted firmware PE images for local review.
// @category Firmware

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public class FirmwareDecompile extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Pass a local output directory");
        }
        Path output = Path.of(args[0]);
        String name = currentProgram.getName();
        Path listing = output.resolve(name + ".c");
        Path index = output.resolve(name + ".tsv");
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IOException(decompiler.getLastMessage());
            }
            try (BufferedWriter code = newWriter(listing); BufferedWriter rows = newWriter(index)) {
                rows.write("rva\tname\taddresses\tdecompile\n");
                FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
                for (Function function : functions) {
                    monitor.checkCancelled();
                    long rva = function.getEntryPoint().subtract(currentProgram.getImageBase());
                    DecompileResults result = decompiler.decompileFunction(function, 15, monitor);
                    boolean completed = result.decompileCompleted();
                    rows.write(String.format("%x\t%s\t%d\t%b\n", rva, function.getName(),
                        function.getBody().getNumAddresses(), completed));
                    if (completed) {
                        code.write(String.format("\n/* RVA 0x%x */\n", rva));
                        code.write(result.getDecompiledFunction().getC());
                        code.newLine();
                    }
                }
            }
        }
        finally {
            decompiler.dispose();
        }
    }

    private static BufferedWriter newWriter(Path path) throws IOException {
        return Files.newBufferedWriter(path, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
    }
}
