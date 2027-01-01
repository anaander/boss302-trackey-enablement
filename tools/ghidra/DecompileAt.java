import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.address.Address;
import ghidra.util.task.ConsoleTaskMonitor;

// Like Decompile, but first disassembles + creates a function at each address if
// one does not already exist (the program was saved with vle=1 context, so new
// disassembly decodes as VLE). Usage: -postScript DecompileAt.java 0x<addr> ...
public class DecompileAt extends GhidraScript {
    public void run() throws Exception {
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        for (String h : getScriptArgs()) {
            String s = (h.startsWith("0x") || h.startsWith("0X")) ? h.substring(2) : h;
            Address a = toAddr(Long.parseLong(s, 16));
            Function fn = getFunctionContaining(a);
            if (fn == null) {
                try { disassemble(a); } catch (Exception e) {}
                try { fn = createFunction(a, null); } catch (Exception e) {}
            }
            if (fn == null) { println("// could not make function @ " + h); continue; }
            println("// ===== " + fn.getName() + " @ " + fn.getEntryPoint() + " =====");
            DecompileResults res = di.decompileFunction(fn, 120, mon);
            if (res != null && res.getDecompiledFunction() != null)
                println(res.getDecompiledFunction().getC());
            else
                println("// decompile failed: " + (res != null ? res.getErrorMessage() : "null"));
            println("");
        }
    }
}
