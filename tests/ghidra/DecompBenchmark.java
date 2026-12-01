// Export pseudocode without seeding function discovery.
// @category Benchmark

import java.io.BufferedWriter;
import java.nio.file.Files;
import java.nio.file.Path;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.listing.Function;

public class DecompBenchmark extends HeadlessScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path output = Path.of(args[0]);
        DecompInterface decompiler = new DecompInterface();
        try (BufferedWriter statuses = Files.newBufferedWriter(output.resolve("status.tsv"))) {
            if (analysisTimeoutOccurred()) {
                throw new IllegalStateException("Ghidra analysis timed out");
            }
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(decompiler.getLastMessage());
            }
            for (String target : Files.readAllLines(Path.of(args[1]))) {
                monitor.checkCancelled();
                String[] columns = target.split("\t");
                String name = columns[0];
                Function function = getFunctionAt(toAddr(Long.parseUnsignedLong(columns[1], 16)));
                if (function == null) {
                    statuses.write(name + "\tmissing\n");
                    continue;
                }
                DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                    statuses.write(name + "\tfailed\n");
                    continue;
                }
                Files.writeString(output.resolve(name + ".c"), result.getDecompiledFunction().getC());
                statuses.write(name + "\tok\n");
            }
        } finally {
            decompiler.dispose();
        }
    }
}
