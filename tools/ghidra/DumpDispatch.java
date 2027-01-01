import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.scalar.Scalar;

// postScript: for each bounded computed-jump dispatcher, recover the jump-table
// base from the preceding e_lis/e_add16i pair and dump handler pointers. Flags the
// entry at a caller-supplied index (default 0x27) and at common UDS service IDs.
//
// NOTE: the cluster has many *0-based internal* switch tables (menu/signal/command
// handlers). UDS service IDs (0x10-0x3E) often fall within their index range by
// coincidence, so a hit here is a lead, not proof of a UDS service router.
//
// Arg 0 (optional): index of interest in hex (default 27).
public class DumpDispatch extends GhidraScript {
    public void run() throws Exception {
        long want = (getScriptArgs().length > 0)
                ? Long.parseLong(getScriptArgs()[0], 16) : 0x27;
        Listing listing = currentProgram.getListing();
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String m = ins.getMnemonicString().toLowerCase();
            if (!(m.equals("se_bctr") || m.equals("bctr"))) continue;

            Long bound = null, hi = null, lo = null;
            Instruction p = ins;
            for (int k = 0; k < 10 && p != null; k++) {
                p = p.getPrevious();
                if (p == null) break;
                String pm = p.getMnemonicString().toLowerCase();
                if ((pm.contains("cmpl") || pm.contains("cmpi")) && bound == null)
                    for (int i = 0; i < p.getNumOperands(); i++)
                        for (Object o : p.getOpObjects(i))
                            if (o instanceof Scalar) bound = ((Scalar) o).getUnsignedValue();
                if (pm.equals("e_lis") && hi == null)
                    for (int i = 0; i < p.getNumOperands(); i++)
                        for (Object o : p.getOpObjects(i))
                            if (o instanceof Scalar) hi = ((Scalar) o).getUnsignedValue();
                if ((pm.equals("e_add16i") || pm.equals("e_add2is")) && lo == null)
                    for (int i = 0; i < p.getNumOperands(); i++)
                        for (Object o : p.getOpObjects(i))
                            if (o instanceof Scalar) lo = ((Scalar) o).getUnsignedValue();
            }
            if (bound == null || hi == null) continue;
            long base = (hi << 16) + (lo == null ? 0 : lo);
            Function fn = getFunctionContaining(ins.getAddress());
            int callers = (fn != null) ? fn.getSymbol().getReferenceCount() : -1;
            println("== dispatcher " + (fn != null ? fn.getName() : "?")
                    + " bctr@" + ins.getAddress() + " callers=" + callers
                    + " bound=0x" + Long.toHexString(bound)
                    + " tableBase=0x" + Long.toHexString(base));
            Address min = currentProgram.getMinAddress(), max = currentProgram.getMaxAddress();
            if (base < min.getOffset() || base > max.getOffset()) {
                println("   (base out of range, skip)"); continue;
            }
            long n = Math.min(bound + 1, 0x90);
            for (long idx = 0; idx < n; idx++) {
                try {
                    long ptr = currentProgram.getMemory().getInt(toAddr(base + idx * 4)) & 0xFFFFFFFFL;
                    boolean uds = (idx == 0x10 || idx == 0x11 || idx == 0x22
                            || idx == 0x2e || idx == 0x31 || idx == 0x3e);
                    if (idx == want || uds)
                        println(String.format("   [0x%02x] -> 0x%06x%s", idx, ptr,
                                idx == want ? "   <<< index of interest" : ""));
                } catch (Exception e) {}
            }
        }
    }
}
