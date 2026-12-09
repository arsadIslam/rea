import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import ghidra.app.decompiler.*;
import java.io.*;
import java.util.*;

public class REInfo extends GhidraScript {
    public void run() throws Exception {
        String out = System.getenv("RE_OUT");
        if (out == null) out = "/tmp/re-out";
        new File(out).mkdirs();
        Program p = currentProgram;

        // ---- summary ----
        PrintWriter s = new PrintWriter(new FileWriter(out + "/01_summary.txt"));
        s.println("Name:        " + p.getName());
        s.println("Format:      " + p.getExecutableFormat());
        s.println("Language:    " + p.getLanguageID());
        s.println("Compiler:    " + p.getCompilerSpec().getCompilerSpecID());
        s.println("ImageBase:   " + p.getImageBase());
        s.println("MD5:         " + p.getExecutableMD5());
        s.println("Functions:   " + p.getFunctionManager().getFunctionCount());
        s.println("Symbols:     " + p.getSymbolTable().getNumSymbols());
        s.println();
        s.println("Entry points:");
        SymbolTable st = p.getSymbolTable();
        ghidra.program.model.address.AddressIterator eit = st.getExternalEntryPointIterator();
        while (eit.hasNext()) {
            ghidra.program.model.address.Address a = eit.next();
            Function f = p.getFunctionManager().getFunctionAt(a);
            s.println("   " + a + "  " + (f!=null?f.getName():"(no func)"));
        }
        s.println();
        s.println("Memory map:");
        for (MemoryBlock b : p.getMemory().getBlocks()) {
            s.printf("   %-10s %s - %s  size=0x%x  %s%s%s%n", b.getName(), b.getStart(), b.getEnd(),
                b.getSize(), b.isRead()?"r":"-", b.isWrite()?"w":"-", b.isExecute()?"x":"-");
        }
        s.close();

        // ---- imports ----
        PrintWriter imp = new PrintWriter(new FileWriter(out + "/02_imports.txt"));
        ExternalManager em = p.getExternalManager();
        for (String lib : em.getExternalLibraryNames()) {
            imp.println("[" + lib + "]");
            ExternalLocationIterator it = em.getExternalLocations(lib);
            while (it.hasNext()) { ExternalLocation el = it.next(); imp.println("    " + el.getLabel()); }
        }
        imp.close();

        // ---- functions ----
        PrintWriter fl = new PrintWriter(new FileWriter(out + "/03_functions.txt"));
        FunctionIterator fit = p.getFunctionManager().getFunctions(true);
        int named = 0;
        while (fit.hasNext()) {
            Function f = fit.next();
            long sz = f.getBody().getNumAddresses();
            fl.printf("%s  size=%-7d %s%n", f.getEntryPoint(), sz, f.getName());
            if (!f.getName().startsWith("FUN_")) named++;
        }
        fl.close();

        // ---- strings ----
        PrintWriter sw = new PrintWriter(new FileWriter(out + "/04_strings.txt"));
        int nstr = 0;
        DataIterator di = p.getListing().getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            if (d.hasStringValue()) { sw.println(d.getAddress() + "  " + d.getValue()); nstr++; }
        }
        sw.close();

        // ---- decompile entry + up to N notable functions ----
        DecompInterface dec = new DecompInterface();
        dec.openProgram(p);
        PrintWriter dc = new PrintWriter(new FileWriter(out + "/05_decompiled.c"));
        List<Function> targets = new ArrayList<>();
        ghidra.program.model.address.AddressIterator e2 = st.getExternalEntryPointIterator();
        while (e2.hasNext()) {
            Function f = p.getFunctionManager().getFunctionAt(e2.next());
            if (f != null) targets.add(f);
        }
        // add a few named functions of interest
        int added = 0;
        FunctionIterator fit2 = p.getFunctionManager().getFunctions(true);
        while (fit2.hasNext() && added < 8) {
            Function f = fit2.next();
            String n = f.getName().toLowerCase();
            if (n.contains("winmain") || n.contains("entry") || n.equals("main")) {
                if (!targets.contains(f)) { targets.add(f); added++; }
            }
        }
        for (Function f : targets) {
            DecompileResults r = dec.decompileFunction(f, 60, monitor);
            dc.println("// ===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            if (r != null && r.decompileCompleted()) dc.println(r.getDecompiledFunction().getC());
            else dc.println("// decompile failed: " + (r!=null?r.getErrorMessage():"null"));
            dc.println();
        }
        dc.close();

        println("RE extraction written to " + out + " (functions=" + p.getFunctionManager().getFunctionCount() + ", named=" + named + ", strings=" + nstr + ")");
    }
}
