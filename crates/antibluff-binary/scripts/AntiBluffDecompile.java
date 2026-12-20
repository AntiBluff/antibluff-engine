// AntiBluffDecompile.java - Headless Ghidra post-script for sink-driven binary reverse engineering.
// Identifies functions connected to dangerous capability sinks (network, execution, dynamic loading,
// keychain/credentials, anti-debugging) up to 2 hops in the call graph and exports decompiled pseudo-C as JSON.
//@category Security

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

import java.io.FileWriter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class AntiBluffDecompile extends GhidraScript {

    private static final List<String> DANGEROUS_SINKS = Arrays.asList(
        "system", "_system", "popen", "_popen", "execl", "execle", "execlp",
        "execv", "execve", "_execve", "execvp", "posix_spawn", "_posix_spawn",
        "posix_spawnp", "_posix_spawnp", "fork", "_fork", "NSTask",
        "socket", "_socket", "connect", "_connect", "sendto", "_sendto",
        "recv", "_recv", "recvfrom", "_recvfrom", "getaddrinfo", "_getaddrinfo",
        "curl_easy_init", "curl_easy_perform", "curl_easy_setopt",
        "dlopen", "_dlopen", "dlsym", "_dlsym", "ptrace", "_ptrace",
        "sysctl", "_sysctl", "mprotect", "_mprotect",
        "SecItemCopyMatching", "_SecItemCopyMatching",
        "SecKeychainFindGenericPassword", "AuthorizationExecuteWithPrivileges",
        "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
        "WinExec", "VirtualAlloc", "VirtualProtect", "LoadLibraryA", "GetProcAddress",
        "InternetOpenA", "HttpSendRequestA", "WSAStartup"
    );

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outputPath = (args != null && args.length > 0) ? args[0] : "/tmp/antibluff_ghidra_out.json";

        DecompInterface decomp = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decomp.setOptions(options);
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(true);
        decomp.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        SymbolTable st = currentProgram.getSymbolTable();

        int totalFunctions = 0;
        List<Function> nonThunkFunctions = new ArrayList<>();
        FunctionIterator allIter = fm.getFunctions(true);
        while (allIter.hasNext() && !monitor.isCancelled()) {
            Function f = allIter.next();
            totalFunctions++;
            if (!f.isThunk() && !f.isExternal()) {
                nonThunkFunctions.add(f);
            }
        }

        // Map target function entry address -> Set of matched sink names
        Map<Address, Function> targetFunctions = new LinkedHashMap<>();
        Map<Address, Set<String>> matchedSinksMap = new HashMap<>();

        // 1. Scan all symbols and functions for dangerous sink references
        SymbolIterator symIter = st.getAllSymbols(true);
        while (symIter.hasNext() && !monitor.isCancelled()) {
            Symbol sym = symIter.next();
            String symName = sym.getName();
            String matchedSink = matchDangerousSink(symName);
            if (matchedSink == null) {
                continue;
            }

            // Find all references to this symbol
            ReferenceIterator refIter = rm.getReferencesTo(sym.getAddress());
            while (refIter.hasNext() && !monitor.isCancelled()) {
                Reference ref = refIter.next();
                Function caller = fm.getFunctionContaining(ref.getFromAddress());
                if (caller == null) {
                    continue;
                }
                if (caller.isThunk()) {
                    // Traverse references to the thunk itself
                    for (Function thunkCaller : caller.getCallingFunctions(monitor)) {
                        if (!thunkCaller.isThunk() && !thunkCaller.isExternal()) {
                            addTarget(targetFunctions, matchedSinksMap, thunkCaller, matchedSink);
                            // 2nd hop callers
                            for (Function hop2 : thunkCaller.getCallingFunctions(monitor)) {
                                if (!hop2.isThunk() && !hop2.isExternal()) {
                                    addTarget(targetFunctions, matchedSinksMap, hop2, matchedSink + " (via " + thunkCaller.getName() + ")");
                                }
                            }
                        }
                    }
                } else if (!caller.isExternal()) {
                    addTarget(targetFunctions, matchedSinksMap, caller, matchedSink);
                    for (Function hop2 : caller.getCallingFunctions(monitor)) {
                        if (!hop2.isThunk() && !hop2.isExternal()) {
                            addTarget(targetFunctions, matchedSinksMap, hop2, matchedSink + " (via " + caller.getName() + ")");
                        }
                    }
                }
            }
        }

        // 2. Also inspect direct called functions of every non-thunk function (for small/medium binaries;
        //    for large binaries >300 functions, Step 1's indexed ReferenceManager already covers all symbol xrefs in O(1))
        if (nonThunkFunctions.size() <= 300) {
            for (Function f : nonThunkFunctions) {
                if (monitor.isCancelled()) {
                    break;
                }
                for (Function called : f.getCalledFunctions(monitor)) {
                    String matchedSink = matchDangerousSink(called.getName());
                    if (matchedSink != null) {
                        addTarget(targetFunctions, matchedSinksMap, f, matchedSink);
                        for (Function hop2 : f.getCallingFunctions(monitor)) {
                            if (!hop2.isThunk() && !hop2.isExternal()) {
                                addTarget(targetFunctions, matchedSinksMap, hop2, matchedSink + " (via " + f.getName() + ")");
                            }
                        }
                    }
                }
            }
        }

        // 3. If the binary is small (<= 15 non-thunk functions) or has main/entry, ensure main/entry is included
        for (Function f : nonThunkFunctions) {
            String name = f.getName();
            if (name.equals("main") || name.equals("_main") || name.equals("entry") || nonThunkFunctions.size() <= 15) {
                addTarget(targetFunctions, matchedSinksMap, f, "entry_or_core_function");
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{\"total_functions\":").append(totalFunctions).append(",\"sink_functions\":[");

        int exported = 0;
        int maxFunctionsToDecompile = 12;
        for (Map.Entry<Address, Function> entry : targetFunctions.entrySet()) {
            if (exported >= maxFunctionsToDecompile || monitor.isCancelled()) {
                break;
            }
            Function func = entry.getValue();
            DecompileResults res = decomp.decompileFunction(func, 10, monitor);
            String cCode = "";
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                cCode = res.getDecompiledFunction().getC();
            }

            Set<String> sinks = matchedSinksMap.getOrDefault(entry.getKey(), new HashSet<>());
            List<String> callers = new ArrayList<>();
            for (Function c : func.getCallingFunctions(monitor)) {
                callers.add(c.getName());
            }
            List<String> callees = new ArrayList<>();
            for (Function c : func.getCalledFunctions(monitor)) {
                callees.add(c.getName());
            }

            if (exported > 0) {
                sb.append(",");
            }
            exported++;

            sb.append("{");
            sb.append("\"name\":\"").append(escapeJson(func.getName())).append("\",");
            sb.append("\"address\":\"0x").append(func.getEntryPoint().toString()).append("\",");
            sb.append("\"size\":").append(func.getBody().getNumAddresses()).append(",");
            sb.append("\"matched_sinks\":").append(toJsonStringArray(sinks)).append(",");
            sb.append("\"callers\":").append(toJsonStringArray(callers)).append(",");
            sb.append("\"callees\":").append(toJsonStringArray(callees)).append(",");
            sb.append("\"decompiled_c\":\"").append(escapeJson(cCode)).append("\"");
            sb.append("}");
        }

        sb.append("]}");

        FileWriter fw = new FileWriter(outputPath);
        fw.write(sb.toString());
        fw.close();

        decomp.dispose();
    }

    private void addTarget(
        Map<Address, Function> targetFunctions,
        Map<Address, Set<String>> matchedSinksMap,
        Function func,
        String sinkName
    ) {
        Address addr = func.getEntryPoint();
        targetFunctions.putIfAbsent(addr, func);
        matchedSinksMap.computeIfAbsent(addr, k -> new HashSet<>()).add(sinkName);
    }

    private String matchDangerousSink(String symbolName) {
        if (symbolName == null) return null;
        String clean = symbolName;
        while (clean.startsWith("_")) {
            clean = clean.substring(1);
        }
        int atIdx = clean.indexOf('@');
        if (atIdx > 0) {
            clean = clean.substring(0, atIdx);
        }
        for (String sink : DANGEROUS_SINKS) {
            String cleanSink = sink.startsWith("_") ? sink.substring(1) : sink;
            if (clean.equals(cleanSink) || symbolName.equals(sink)) {
                return cleanSink;
            }
        }
        return null;
    }

    private String toJsonStringArray(Iterable<String> items) {
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        for (String item : items) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(escapeJson(item)).append("\"");
        }
        sb.append("]");
        return sb.toString();
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }
}
