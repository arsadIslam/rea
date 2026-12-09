import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.*;
import java.io.*;
import java.util.*;

public class TraceString extends GhidraScript {
    public void run() throws Exception {
        String q = System.getenv("TRACE_Q");
        if (q == null) q = "missav";
        String out = System.getenv("RE_OUT");
        if (out == null) out = "/tmp/re-out";
        PrintWriter w = new PrintWriter(new FileWriter(out + "/trace_" + q.replaceAll("[^a-zA-Z0-9]", "") + ".txt"));
        Program p = currentProgram;
        Listing lst = p.getListing();
        ReferenceManager rm = p.getReferenceManager();
        FunctionManager fm = p.getFunctionManager();

        w.println("=== Trace of substring: \"" + q + "\" in " + p.getName() + " ===\n");

        // 1) raw byte scan (ASCII) across initialized memory, to catch every hit
        w.println("--- raw ASCII byte-scan hits ---");
        List<Address> hits = new ArrayList<>();
        Memory mem = p.getMemory();
        byte[] needle = q.getBytes("US-ASCII");
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized()) continue;
            Address a = b.getStart();
            Address found;
            while ((found = mem.findBytes(a, b.getEnd(), needle, null, true, monitor)) != null) {
                hits.add(found);
                a = found.add(1);
                if (a.compareTo(b.getEnd()) >= 0) break;
            }
        }
        for (Address h : hits) {
            Data d = lst.getDataContaining(h);
            String val = (d != null && d.hasStringValue()) ? ("\"" + d.getValue() + "\" @ " + d.getAddress()) : "(not a defined string)";
            w.println("  " + h + "  " + val);
        }
        w.println();

        // 2) defined strings containing q
        w.println("--- defined strings containing \"" + q + "\" ---");
        List<Address> strAddrs = new ArrayList<>();
        DataIterator di = lst.getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            if (d.hasStringValue()) {
                String v = String.valueOf(d.getValue());
                if (v.toLowerCase().contains(q.toLowerCase())) {
                    strAddrs.add(d.getAddress());
                    w.println("  " + d.getAddress() + "  (" + d.getDataType().getName() + ")  \"" + v + "\"");
                }
            }
        }
        w.println();

        // 3) references + containing functions
        w.println("--- references to those strings ---");
        Set<Function> refFuncs = new LinkedHashSet<>();
        for (Address sa : strAddrs) {
            ReferenceIterator it = rm.getReferencesTo(sa);
            boolean any = false;
            while (it.hasNext()) {
                Reference r = it.next();
                any = true;
                Address from = r.getFromAddress();
                Function f = fm.getFunctionContaining(from);
                w.println("  " + sa + " <- " + from + "  [" + r.getReferenceType() + "]  in " +
                          (f != null ? f.getName() + " @ " + f.getEntryPoint() : "(no function)"));
                if (f != null) refFuncs.add(f);
            }
            if (!any) {
                // maybe a pointer elsewhere points at the string; scan for the 32-bit address constant
                w.println("  " + sa + " <- (no direct references; checking pointer table...)");
                scanPointerTable(w, p, sa);
            }
        }
        w.println();

        // 4) context: data items around each string (site-list table?)
        w.println("--- data neighbourhood of each string (±0x80) ---");
        for (Address sa : strAddrs) {
            w.println("  near " + sa + ":");
            Address start = sa.subtract(Math.min(0x80, sa.getOffset()));
            DataIterator nd = lst.getDefinedData(start, true);
            int n = 0;
            while (nd.hasNext() && n < 12) {
                Data d = nd.next();
                if (d.getAddress().getOffset() > sa.getOffset() + 0x80) break;
                if (d.hasStringValue()) { w.println("     " + d.getAddress() + "  \"" + d.getValue() + "\""); n++; }
            }
        }
        w.println();

        // 5) decompile referencing functions
        w.println("--- decompiled referencing functions ---");
        DecompInterface dec = new DecompInterface();
        dec.openProgram(p);
        int cap = 0;
        for (Function f : refFuncs) {
            if (cap++ >= 12) { w.println("// (more functions omitted)"); break; }
            w.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            // callers (reachability hint)
            Set<Function> callers = f.getCallingFunctions(monitor);
            w.println("// called by " + callers.size() + " function(s): " + summarize(callers));
            DecompileResults dr = dec.decompileFunction(f, 60, monitor);
            if (dr != null && dr.decompileCompleted()) w.println(dr.getDecompiledFunction().getC());
            else w.println("// decompile failed");
            w.println();
        }
        w.close();
        println("trace written for \"" + q + "\": strings=" + strAddrs.size() + " refFuncs=" + refFuncs.size() + " rawHits=" + hits.size());
    }

    private String summarize(Set<Function> fs) {
        StringBuilder sb = new StringBuilder();
        int i = 0;
        for (Function f : fs) { if (i++ > 0) sb.append(", "); sb.append(f.getName()); if (i >= 8) { sb.append(", ..."); break; } }
        return sb.toString();
    }

    private void scanPointerTable(PrintWriter w, Program p, Address target) throws Exception {
        long t = target.getOffset();
        byte[] le = new byte[]{(byte)(t&0xff),(byte)((t>>8)&0xff),(byte)((t>>16)&0xff),(byte)((t>>24)&0xff)};
        Memory mem = p.getMemory();
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized()) continue;
            Address a = b.getStart(), f;
            while ((f = mem.findBytes(a, b.getEnd(), le, null, true, monitor)) != null) {
                Function fn = p.getFunctionManager().getFunctionContaining(f);
                w.println("     ptr@" + f + (fn != null ? "  in " + fn.getName() : "  (in " + b.getName() + ")"));
                a = f.add(1);
                if (a.compareTo(b.getEnd()) >= 0) break;
            }
        }
    }
}
