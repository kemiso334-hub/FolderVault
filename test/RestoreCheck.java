import com.shiati.foldervault.*;
import java.io.*;
import java.util.*;

public class RestoreCheck {
    public static void main(String[] args) throws Exception {
        String vault = args[0];
        VaultReader.VaultInfo info;
        try (InputStream in = new FileInputStream(vault)) { info = VaultReader.readAndVerify(in, null); }
        System.out.println("verify v=" + info.formatVersion + " fullyValid=" + info.fullyValid + " err=" + info.errorMessage);
        if (!info.fullyValid) throw new AssertionError("verify failed");
        final File outDir = new File("test-work/restore-check");
        outDir.mkdirs();
        HashSet<Integer> sel = new HashSet<Integer>();
        for (int i = 0; i < info.entries.size(); i++) if (!info.entries.get(i).isFolder) sel.add(i);
        VaultReader.OutputFactory factory = new VaultReader.OutputFactory() {
            public OutputStream openOutput(VaultEntry e) throws IOException {
                File f = new File(outDir, e.relativePath);
                if (f.getParentFile() != null) f.getParentFile().mkdirs();
                return new FileOutputStream(f);
            }
            public void discard(VaultEntry e) { new File(outDir, e.relativePath).delete(); }
        };
        int restored;
        try (InputStream in = new FileInputStream(vault)) {
            restored = VaultReader.restoreSelected(in, info.entries, sel, factory, null);
        }
        System.out.println("restoreSelected returned " + restored + " (no exception) version=" + info.formatVersion);
        if (restored != info.fileCount) throw new AssertionError("count mismatch");
        System.out.println("RESTORE CHECK OK");
    }
}
