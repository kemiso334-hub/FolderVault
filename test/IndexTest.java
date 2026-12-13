import com.shiati.foldervault.*;
import java.io.*;

public class IndexTest {
    public static void main(String[] args) throws Exception {
        String path = args[0];
        // readIndex on a real vault: must parse entries, headerValid, no crash
        VaultReader.VaultInfo idx;
        try (InputStream in = new FileInputStream(path)) {
            idx = VaultReader.readIndex(in, null);
        }
        System.out.println("index fullyValid=" + idx.fullyValid + " headerValid=" + idx.headerValid
                + " folders=" + idx.folderCount + " files=" + idx.fileCount
                + " entries=" + idx.entries.size() + " err=" + idx.errorMessage);
        if (!idx.fullyValid || !idx.headerValid) throw new AssertionError("index invalid");
        if (idx.entries.size() != idx.folderCount + idx.fileCount) throw new AssertionError("entry count mismatch");
        for (VaultEntry e : idx.entries) {
            if (!e.isFolder && (e.sha256 == null || e.sha256.length != 32)) throw new AssertionError("bad sha: " + e.relativePath);
        }
        // garbage input must fail cleanly, not crash
        VaultReader.VaultInfo bad = VaultReader.readIndex(new ByteArrayInputStream(new byte[10]), null);
        if (bad.fullyValid) throw new AssertionError("garbage accepted");
        System.out.println("INDEX TEST OK (" + idx.entries.size() + " entries parsed)");
    }
}
