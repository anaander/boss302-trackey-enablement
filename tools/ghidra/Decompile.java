import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.address.Address;
import ghidra.util.task.ConsoleTaskMonitor;

// postScript: decompile the function(s) containing the given address arg(s) and
// print the C. Usage: -postScript Decompile.java 0x<addr> [0x<addr> ...]
public class Decompile extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        for (String h : args) {
            String s = (h.startsWith("0x") || h.startsWith("0X")) ? h.substring(2) : h;
            Address a = toAddr(Long.parseLong(s, 16));
            Function fn = getFunctionContaining(a);
            if (fn == null) { println("// no function @ " + h); continue; }
            println("// ===== " + fn.getName() + " @ " + fn.getEntryPoint()
                    + "  (refs: " + fn.getSymbol().getReferenceCount() + ") =====");
            DecompileResults res = di.decompileFunction(fn, 120, mon);
            if (res != null && res.getDecompiledFunction() != null)
                println(res.getDecompiledFunction().getC());
            else
                println("// decompile failed: " + (res != null ? res.getErrorMessage() : "null"));
            println("");
        }
    }
}
