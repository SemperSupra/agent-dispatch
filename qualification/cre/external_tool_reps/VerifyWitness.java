//@category Analysis
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;

public class VerifyWitness extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 || currentProgram == null) {
            throw new IllegalArgumentException("expected receipt and output paths");
        }
        Path input = Path.of(args[0]);
        if (Files.size(input) > 16384) {
            throw new IllegalArgumentException("receipt exceeds bound");
        }
        JsonObject receipt = JsonParser.parseString(Files.readString(input)).getAsJsonObject();
        if (!"cre.external-tool-rep/1".equals(receipt.get("schema").getAsString())
                || !currentProgram.getExecutableSHA256().equals(receipt.get("artifact_sha256").getAsString())) {
            throw new IllegalStateException("receipt artifact mismatch");
        }
        long rva = receipt.get("observed_rva").getAsLong();
        JsonObject location = receipt.getAsJsonObject("location");
        if (!"elf-rva".equals(location.get("namespace").getAsString())
                || location.get("value").getAsLong() != rva) {
            throw new IllegalStateException("receipt location mismatch");
        }
        Address address = currentProgram.getImageBase().addNoWrap(rva);
        Function function = currentProgram.getFunctionManager().getFunctionAt(address);
        if (function == null || !"fixture_target".equals(function.getName())) {
            throw new IllegalStateException("receipt did not resolve to fixture entry");
        }
        JsonObject result = new JsonObject();
        result.addProperty("receipt_id", receipt.get("receipt_id").getAsString());
        result.addProperty("artifact_sha256", currentProgram.getExecutableSHA256());
        result.addProperty("session_id", receipt.get("session_id").getAsString());
        result.addProperty("observed_revision", receipt.get("observed_revision").getAsInt());
        result.addProperty("resolved_rva", rva);
        result.addProperty("function", function.getName());
        Files.writeString(Path.of(args[1]), result.toString() + "\n");
    }
}
