// Post-analysis export for Red-Team's ghidra module. Run by analyzeHeadless as
//   -postScript ExportAnalysis.java <outDir> <maxDecompiled> <decompileSeconds>
// It writes functions.jsonl, strings.jsonl, imports.json, decompiled.jsonl and, last, done.json. The Python side
// reads those files only; done.json is how it knows the export finished.
//@category Red-Team

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.util.DefinedStringIterator;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashSet;
import java.util.Set;

public class ExportAnalysis extends GhidraScript {

    private static String q(String text) {
        if (text == null) {
            return "\"\"";
        }
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20 || c == 0x7f) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.append('"').toString();
    }

    private static String names(Set<Function> functions) {
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        for (Function f : functions) {
            if (!first) {
                out.append(',');
            }
            first = false;
            out.append(q(f.getName()));
        }
        return out.append(']').toString();
    }

    private BufferedWriter open(File dir, String name) throws IOException {
        return Files.newBufferedWriter(new File(dir, name).toPath(), StandardCharsets.UTF_8);
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) {
            throw new IllegalArgumentException("usage: ExportAnalysis.java <outDir> <maxDecompiled> <decompileSeconds>");
        }
        File dir = new File(args[0]);
        int maxDecompiled = Integer.parseInt(args[1]);
        int seconds = Integer.parseInt(args[2]);

        int functionCount = 0;
        int decompiled = 0;
        int failed = 0;
        Set<String> imports = new LinkedHashSet<>();

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (BufferedWriter fns = open(dir, "functions.jsonl"); BufferedWriter code = open(dir, "decompiled.jsonl")) {
            FunctionIterator all = currentProgram.getFunctionManager().getFunctions(true);
            for (Function f : all) {
                if (monitor.isCancelled()) {
                    break;
                }
                functionCount++;
                Set<Function> callees = f.getCalledFunctions(monitor);
                Set<Function> callers = f.getCallingFunctions(monitor);
                for (Function callee : callees) {
                    if (callee.isExternal() || callee.isThunk()) {
                        imports.add(callee.getName());
                    }
                }
                String address = "0x" + f.getEntryPoint().toString();
                fns.write("{\"address\":" + q(address) + ",\"name\":" + q(f.getName())
                        + ",\"display\":" + q(f.getName(true)) + ",\"size\":" + f.getBody().getNumAddresses()
                        + ",\"external\":" + f.isExternal() + ",\"thunk\":" + f.isThunk()
                        + ",\"callers\":" + callers.size() + ",\"callees\":" + names(callees) + "}\n");
                if (f.isExternal() || f.isThunk() || decompiled + failed >= maxDecompiled) {
                    continue;
                }
                DecompileResults result = decompiler.decompileFunction(f, seconds, monitor);
                if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    code.write("{\"address\":" + q(address) + ",\"name\":" + q(f.getName()) + ",\"pseudocode\":"
                            + q(result.getDecompiledFunction().getC()) + "}\n");
                    decompiled++;
                } else {
                    failed++;
                }
            }
        } finally {
            decompiler.dispose();
        }

        int stringCount = 0;
        try (BufferedWriter out = open(dir, "strings.jsonl")) {
            for (Data data : DefinedStringIterator.forProgram(currentProgram)) {
                StringDataInstance instance = StringDataInstance.getStringDataInstance(data);
                String value = instance.getStringValue();
                if (value == null || value.isEmpty()) {
                    continue;
                }
                out.write("{\"address\":" + q("0x" + data.getAddress().toString()) + ",\"length\":" + value.length()
                        + ",\"value\":" + q(value.length() > 4096 ? value.substring(0, 4096) : value) + "}\n");
                stringCount++;
            }
        }

        StringBuilder list = new StringBuilder("[");
        boolean first = true;
        for (String name : imports) {
            if (!first) {
                list.append(',');
            }
            first = false;
            list.append(q(name));
        }
        list.append(']');
        Files.write(new File(dir, "imports.json").toPath(), list.toString().getBytes(StandardCharsets.UTF_8));

        String done = "{\"functions\":" + functionCount + ",\"decompiled\":" + decompiled + ",\"decompile_failed\":" + failed
                + ",\"strings\":" + stringCount + ",\"imports\":" + imports.size() + ",\"format\":\"redteam-ghidra-export-1\""
                + ",\"program\":" + q(currentProgram.getName()) + ",\"language\":" + q(currentProgram.getLanguageID().toString())
                + "}";
        Files.write(new File(dir, "done.json").toPath(), done.getBytes(StandardCharsets.UTF_8));
    }
}
