// Public synthetic-only CRE/Ghidra headless qualification script.
// This is NOT a deployed Observatory/QEMU adapter or target firmware script.
//@category CRE.Qualification
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

public class ghn1_export_functions extends GhidraScript {

    private static String escaped(String s) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 32) {
                        out.append(String.format(Locale.ROOT, "\\u%04x", (int)c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }

    @Override
    public void run() throws Exception {
        String[] argv = getScriptArgs();
        if (argv == null || argv.length != 2) {
            throw new IllegalArgumentException("require explicit output and source SHA256");
        }
        String expected = argv[1].toLowerCase(Locale.ROOT);
        if (!expected.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("expected exact SHA256");
        }
        Program program = currentProgram;
        if (program == null) {
            throw new IllegalStateException("Ghidra program missing");
        }
        String sha = program.getExecutableSHA256();
        if (sha == null || !sha.toLowerCase(Locale.ROOT).equals(expected)) {
            throw new IllegalStateException("Ghidra imported source digest mismatch");
        }
        long base = program.getImageBase().getOffset();
        if (base < 0) {
            throw new IllegalStateException("unsupported signed image base");
        }
        StringBuilder sb = new StringBuilder();
        sb.append("{\"schema\":\"cre.ghidra.source-ranges/1\",");
        sb.append("\"artifact_sha256\":\"").append(expected).append("\",");
        sb.append("\"program_name\":\"").append(escaped(program.getName())).append("\",");
        sb.append("\"image_base\":").append(base).append(",");
        sb.append("\"functions\":[");
        FunctionIterator it = program.getFunctionManager().getFunctions(true);
        int count = 0;
        while (it.hasNext()) {
            Function function = it.next();
            long entry = function.getEntryPoint().getOffset() - base;
            if (entry < 0) {
                throw new IllegalStateException("negative function RVA");
            }
            if (count++ > 0) {
                sb.append(",");
            }
            sb.append("{\"name\":\"").append(escaped(function.getName())).append("\",");
            sb.append("\"entry_rva\":").append(entry).append(",\"ranges\":[");
            AddressRangeIterator ranges = function.getBody().getAddressRanges(true);
            int rangeCount = 0;
            while (ranges.hasNext()) {
                AddressRange range = ranges.next();
                long first = range.getMinAddress().getOffset() - base;
                long last = range.getMaxAddress().getOffset() - base + 1;
                if (first < 0 || last <= first) {
                    throw new IllegalStateException("unsupported Ghidra address-space/range");
                }
                if (rangeCount++ > 0) {
                    sb.append(",");
                }
                sb.append("{\"start_rva\":").append(first)
                  .append(",\"end_exclusive_rva\":").append(last).append("}");
            }
            if (rangeCount == 0) {
                throw new IllegalStateException("function body without ranges");
            }
            sb.append("]}");
        }
        if (count < 4) {
            throw new IllegalStateException("Ghidra found too few source-known functions");
        }
        sb.append("],");
        sb.append("\"scope\":\"public synthetic static function intervals, not dynamic QEMU execution\"}\n");
        Files.write(Paths.get(argv[0]), sb.toString().getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        println("CRE_GHN1_NATIVE_EXPORT:PASS functions=" + count + " sha256=" + expected);
    }
}
