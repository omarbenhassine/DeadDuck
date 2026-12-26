import java.io.BufferedOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TimeoutTaskMonitor;

/**
 * Turns every function of a program back into readable code.
 *
 * Arguments: the program, a folder for the output, seconds for all of it, and the most bytes of
 * code to write. Writes code.c, and functions.tsv with one line for each function.
 */
public class TakeApart implements GhidraLaunchable {
    private static final int SECONDS_EACH = 30;

    @Override
    public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        File sample = new File(args[0]);
        Path folder = Path.of(args[1]);
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(Long.parseLong(args[2]));
        Application.initializeApplication(layout, new HeadlessGhidraApplicationConfiguration());
        // No project, so nothing but the results is written.
        Program program = ProgramLoader.builder().source(sample).log(new MessageLog())
            .load().getPrimaryDomainObject(this);
        boolean finished = analyse(program, secondsLeft(end) / 2);
        write(program, folder, end, Long.parseLong(args[3]), finished);
        // Closing everything tidily would only take time, because the container goes away.
        Runtime.getRuntime().halt(0);
    }

    private static long secondsLeft(long end) {
        return TimeUnit.NANOSECONDS.toSeconds(end - System.nanoTime());
    }

    private static boolean analyse(Program program, long seconds) throws Exception {
        TaskMonitor limit = TimeoutTaskMonitor.timeoutIn(seconds, TimeUnit.SECONDS);
        int change = program.startTransaction("analysis");
        try {
            AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
            // This one starts a script, which Ghidra would have to compile first.
            program.getOptions(Program.ANALYSIS_PROPERTIES).setBoolean("WindowsResourceReference", false);
            manager.initializeOptions();
            manager.reAnalyzeAll(null);
            manager.startAnalysis(limit);
        } finally {
            program.endTransaction(change, true);
        }
        return !limit.isCancelled();
    }

    private static void write(Program program, Path folder, long end, long largest, boolean finished)
            throws IOException {
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(program);
        List<Function> functions = new ArrayList<>();
        for (Function function : program.getFunctionManager().getFunctions(true)) {
            if (!function.isExternal() && !function.isThunk()) {
                functions.add(function);
            }
        }
        long place = 0;
        String stopped = finished ? "" : "analysis";
        try (OutputStream code = new BufferedOutputStream(Files.newOutputStream(folder.resolve("code.c")));
                PrintWriter list = new PrintWriter(folder.resolve("functions.tsv").toFile(), StandardCharsets.UTF_8)) {
            for (Function function : functions) {
                long left = secondsLeft(end);
                if (left <= 0) {
                    stopped = "time";
                    break;
                }
                DecompileResults result =
                    decompiler.decompileFunction(function, (int) Math.min(SECONDS_EACH, left), TaskMonitor.DUMMY);
                boolean read = result.decompileCompleted() && result.getDecompiledFunction() != null;
                String body = read ? result.getDecompiledFunction().getC().strip() : "/* could not be read */";
                String name = oneLine(function.getName(true));
                String text = "// " + function.getEntryPoint() + "  " + name + "\n"
                    + calls("called by", function.getCallingFunctions(TaskMonitor.DUMMY))
                    + calls("calls", function.getCalledFunctions(TaskMonitor.DUMMY)) + body + "\n\n";
                byte[] data = text.getBytes(StandardCharsets.UTF_8);
                if (place + data.length > largest) {
                    stopped = "size";
                    break;
                }
                code.write(data);
                list.println(String.join("\t",
                    Long.toHexString(function.getEntryPoint().getOffset()), String.valueOf(place),
                    String.valueOf(data.length), String.valueOf(function.getBody().getNumAddresses()),
                    read ? "read" : "failed", name));
                place += data.length;
            }
            list.println("end\t" + functions.size() + "\t" + stopped + "\t"
                + program.getImageBase().getOffset() + "\t" + program.getLanguageID() + "\t"
                + program.getCompilerSpec().getCompilerSpecID());
        }
    }

    private static String calls(String what, Set<Function> others) {
        Set<String> names = new TreeSet<>();
        for (Function other : others) {
            names.add(oneLine(other.getName(true)));
        }
        if (names.isEmpty()) {
            return "";
        }
        List<String> shown = new ArrayList<>(names).subList(0, Math.min(names.size(), 30));
        String more = names.size() > 30 ? " and " + (names.size() - 30) + " more" : "";
        return "// " + what + ": " + String.join(", ", shown) + more + "\n";
    }

    /** Names come from the sample, and must not begin a line of their own. */
    private static String oneLine(String name) {
        String clean = name.replaceAll("[\\p{Cntrl}\\p{Zl}\\p{Zp}]", "?");
        return clean.length() > 300 ? clean.substring(0, 300) : clean;
    }
}
