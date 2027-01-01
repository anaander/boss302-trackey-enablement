import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;

// postScript: list bounded computed-jump dispatchers (`se_bctr`) with the bound
// value and the preceding instructions. Useful for locating switch/dispatch tables.
public class FindJumps extends GhidraScript {
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        InstructionIterator it = listing.getInstructions(true);
        int n = 0;
        while (it.hasNext()) {
            Instruction ins = it.next();
            String m = ins.getMnemonicString().toLowerCase();
            if (!(m.equals("se_bctr") || m.equals("bctr")
                    || m.equals("se_bctrl") || m.equals("bctrl"))) continue;

            Function fn = getFunctionContaining(ins.getAddress());
            Instruction p = ins;
            StringBuilder ctx = new StringBuilder();
            Long bound = null;
            for (int k = 0; k < 8 && p != null; k++) {
                p = p.getPrevious();
                if (p == null) break;
                ctx.insert(0, "      " + p.getAddress() + ":  " + p.toString() + "\n");
                String pm = p.getMnemonicString().toLowerCase();
                if (pm.contains("cmpl") || pm.contains("cmpi")) {
                    for (int i = 0; i < p.getNumOperands(); i++)
                        for (Object o : p.getOpObjects(i))
                            if (o instanceof Scalar) bound = ((Scalar) o).getUnsignedValue();
                }
            }
            if (bound != null) {
                println("-- dispatcher in " + (fn != null ? fn.getName() : "?")
                        + " at " + ins.getAddress() + "  bound=0x" + Long.toHexString(bound));
                println(ctx.toString() + "      " + ins.getAddress() + ":  " + ins.toString());
                n++;
            }
        }
        println("total bounded computed-jump dispatchers: " + n);
    }
}
