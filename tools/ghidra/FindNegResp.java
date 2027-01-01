import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

// Locate the UDS diagnostic dispatcher / negative-response builder by the set of
// immediate constants each function LOADS (se_li/e_li). The UDS error path loads
// 0x7F (negative-response SID) together with the generic NRCs 0x11/0x12/0x13.
public class FindNegResp extends GhidraScript {
    public void run() throws Exception {
        // NRC-ish values that cluster in a UDS dispatcher/error path
        Set<Long> NRC = new HashSet<>(Arrays.asList(
            0x11L,0x12L,0x13L,0x14L,0x22L,0x24L,0x31L,0x33L,0x35L,0x36L,0x37L,0x78L,0x7EL,0x7FL));
        FunctionManager fm = currentProgram.getFunctionManager();
        List<Object[]> hits = new ArrayList<>();
        for (Function fn : fm.getFunctions(true)) {
            Set<Long> loaded = new HashSet<>();
            InstructionIterator it = currentProgram.getListing().getInstructions(fn.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                String m = ins.getMnemonicString().toLowerCase();
                if (m.equals("se_li") || m.equals("e_li") || m.equals("li")
                        || m.equals("e_add16i") || m.equals("se_addi")) {
                    for (int i=0;i<ins.getNumOperands();i++)
                        for (Object o : ins.getOpObjects(i))
                            if (o instanceof Scalar) {
                                long v = ((Scalar)o).getUnsignedValue();
                                if (NRC.contains(v)) loaded.add(v);
                            }
                }
            }
            boolean has7f = loaded.contains(0x7FL);
            int generic = 0;
            for (long g : new long[]{0x11L,0x12L,0x13L}) if (loaded.contains(g)) generic++;
            if (has7f && generic >= 2) {
                hits.add(new Object[]{fn, loaded, generic});
            }
        }
        println("== functions loading 0x7F + >=2 of {0x11,0x12,0x13} (UDS dispatcher/neg-resp) ==");
        for (Object[] h : hits) {
            Function fn = (Function)h[0];
            println("  " + fn.getName() + "@" + fn.getEntryPoint()
                    + "  callers=" + fn.getSymbol().getReferenceCount()
                    + "  loaded=" + new TreeSet<>((Set<Long>)h[1]));
        }
        println("  (" + hits.size() + " candidates)");
    }
}
