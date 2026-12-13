// @category Analysis
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.util.task.TaskMonitor;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;

public class ExportDecomp extends ghidra.app.script.GhidraScript {
    @Override
    public void run() throws Exception {
        String outDir = getScriptArgs()[0];
        if (outDir.toLowerCase().contains("(m)")) {
            throw new IllegalArgumentException("Refusing output path containing (m)");
        }
        File directory = new File(outDir);
        if (!directory.exists() && !directory.mkdirs()) {
            throw new IllegalStateException("Could not create output directory: " + outDir);
        }
        File outputFile = new File(directory, "functions.c");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        int count = 0;
        try (BufferedWriter output = new BufferedWriter(new FileWriter(outputFile))) {
            output.write("/* Ghidra decompiler pseudocode, not original source.\n");
            output.write(" * Input: " + currentProgram.getName() + " */\n");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext() && !monitor.isCancelled()) {
                Function function = functions.next();
                if (function.isExternal()) continue;
                DecompileResults result = decompiler.decompileFunction(function, 45, monitor);
                output.write("\n/* Function " + function.getName() + " at " + function.getEntryPoint() + " */\n");
                if (result != null && result.decompileCompleted()) {
                    output.write(result.getDecompiledFunction().getC());
                    output.write("\n");
                } else {
                    output.write("/* decompilation failed: " + (result == null ? "no result" : result.getErrorMessage()) + " */\n");
                }
                count++;
                if (count % 100 == 0) {
                    output.flush();
                    println("Decompiled " + count + " functions");
                }
            }
        } finally {
            decompiler.dispose();
        }
        println("Exported " + count + " functions to " + outputFile.getAbsolutePath());
    }
}
