import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.ProgramContext;
import java.io.*;
import java.math.BigInteger;

// preScript: force VLE decoding, then seed disassembly at known entry points.
//   1) set the 'vle' context register = 1 over the whole image (this language
//      defaults to non-VLE PowerPC and mis-decodes the image otherwise);
//   2) disassemble + create a function at each address listed in the entries file.
// Arg 0: path to the entries file (one 0x-prefixed address per line, from
//        gen_entries.py). Defaults to "entries.txt" in the working directory.
public class MakeFuncs extends GhidraScript {
    public void run() throws Exception {
        String path = (getScriptArgs().length > 0) ? getScriptArgs()[0] : "entries.txt";

        ProgramContext ctx = currentProgram.getProgramContext();
        Register vle = ctx.getRegister("vle");
        if (vle == null) {
            println("ERROR: no 'vle' context register - wrong language? "
                    + "Use PowerPC:BE:64:VLE-32addr.");
            return;
        }
        ctx.setValue(vle, currentProgram.getMinAddress(), currentProgram.getMaxAddress(),
                     BigInteger.ONE);
        println("set vle=1 over " + currentProgram.getMinAddress() + ".."
                + currentProgram.getMaxAddress());

        BufferedReader br = new BufferedReader(new FileReader(path));
        String line;
        int seen = 0, dis = 0, made = 0;
        while ((line = br.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty()) continue;
            if (line.startsWith("0x") || line.startsWith("0X")) line = line.substring(2);
            Address a = toAddr(Long.parseLong(line, 16));
            seen++;
            try { if (disassemble(a)) dis++; } catch (Exception e) {}
            try { if (createFunction(a, null) != null) made++; } catch (Exception e) {}
        }
        br.close();
        println("MakeFuncs: seen " + seen + ", disassembled " + dis + ", created " + made);
    }
}
