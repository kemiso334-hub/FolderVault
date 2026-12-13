import com.shiati.foldervault.*;
import android.content.ContentResolver;
import android.net.Uri;
import java.io.*;
import java.security.MessageDigest;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class BenchMain {
    static double mbps(long bytes, long ms) { return ms <= 0 ? 0 : (bytes / 1048576.0) * 1000.0 / ms; }
    public static void main(String[] args) throws Exception {
        File base = new File("test-work/bench"); File srcDir = new File(base, "src"); srcDir.mkdirs();
        File big = new File(srcDir, "big.bin");
        long target = 512L * 1024 * 1024;
        if (!big.exists() || big.length() != target) {
            try (OutputStream o = new BufferedOutputStream(new FileOutputStream(big), 4*1024*1024)) {
                byte[] buf = new byte[4*1024*1024];
                long written = 0; int seed = 1;
                while (written < target) {
                    for (int i = 0; i < buf.length; i++) buf[i] = (byte)(seed++ * 31 + i);
                    int n = (int) Math.min(buf.length, target - written);
                    o.write(buf, 0, n); written += n;
                }
            }
        }
        double mb = target / 1048576.0;
        System.out.println("bench file MB=" + mb);

        // 1) raw copy read+write
        long t0 = System.nanoTime();
        try (InputStream in = new BufferedInputStream(new FileInputStream(big), 4*1024*1024);
             OutputStream out = new BufferedOutputStream(new FileOutputStream(new File(base,"copy.bin")), 4*1024*1024)) {
            byte[] buf = new byte[4*1024*1024]; int n; while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
        long ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("raw copy: %.1f MB/s (%d ms)%n", mbps(target, ms), ms);
        new File(base,"copy.bin").delete();

        // 2) SHA-256 only (read + hash)
        t0 = System.nanoTime();
        try (InputStream in = new BufferedInputStream(new FileInputStream(big), 4*1024*1024)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[4*1024*1024]; int n; while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            md.digest();
        }
        ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("sha256 only: %.1f MB/s (%d ms)%n", mbps(target, ms), ms);

        // 3) AES-256-GCM encrypt only (read + cipher + write throwaway file)
        SecretKey key = VaultWriter.deriveKey("bench-password".toCharArray(), new byte[16], 600_000);
        t0 = System.nanoTime();
        try (InputStream in = new BufferedInputStream(new FileInputStream(big), 4*1024*1024);
             OutputStream out = new BufferedOutputStream(new FileOutputStream(new File(base,"enc.bin")), 4*1024*1024)) {
            Cipher c = VaultWriter.newCipher(Cipher.ENCRYPT_MODE, key, new byte[12], new byte[0]);
            byte[] buf = new byte[4*1024*1024]; int n;
            while ((n = in.read(buf)) > 0) { byte[] ct = c.update(buf, 0, n); if (ct != null) out.write(ct); }
            byte[] tail = c.doFinal(); if (tail != null) out.write(tail);
        }
        ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("aes-gcm encrypt only: %.1f MB/s (%d ms)%n", mbps(target, ms), ms);
        new File(base,"enc.bin").delete();

        // 4) full vault v2 write + restore
        ContentResolver resolver = new ContentResolver();
        ArrayList<VaultEntry> entries = new ArrayList<VaultEntry>();
        entries.add(new VaultEntry(false, "big.bin", big.length(), null, big.lastModified(), Uri.parse("file://" + big.getAbsolutePath())));
        File v2 = new File(base, "big-v2.fvault");
        t0 = System.nanoTime();
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(v2), 4*1024*1024)) {
            VaultWriter.writeVault(resolver, out, entries, null);
        }
        ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("vault v2 WRITE: %.1f MB/s (%d ms)%n", mbps(target, ms), ms);

        VaultReader.VaultInfo info;
        try (InputStream in = new FileInputStream(v2)) { info = VaultReader.readAndVerify(in, null); }
        System.out.println("v2 verify fullyValid=" + info.fullyValid);

        final File outDir = new File(base, "restored"); outDir.mkdirs();
        HashSet<Integer> sel = new HashSet<Integer>(); sel.add(0);
        VaultReader.OutputFactory factory = new VaultReader.OutputFactory() {
            public OutputStream openOutput(VaultEntry e) throws IOException { return new FileOutputStream(new File(outDir, e.relativePath)); }
            public void discard(VaultEntry e) { new File(outDir, e.relativePath).delete(); }
        };
        t0 = System.nanoTime();
        try (InputStream in = new BufferedInputStream(new FileInputStream(v2))) {
            VaultReader.VaultInfo idx = VaultReader.readIndex(in, null);
            try (InputStream in2 = new BufferedInputStream(new FileInputStream(v2))) {
                VaultReader.restoreSelected(in2, idx.entries, sel, factory, null);
            }
        }
        ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("vault v2 RESTORE (index+restore): %.1f MB/s (%d ms)%n", mbps(target, ms), ms);

        // 5) full vault v3 encrypted write + restore
        File v3 = new File(base, "big-v3.fvault");
        char[] pw = "bench-password".toCharArray();
        t0 = System.nanoTime();
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(v3), 4*1024*1024)) {
            VaultWriter.writeVault(resolver, out, entries, null, pw);
        }
        ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("vault v3(enc) WRITE: %.1f MB/s (%d ms)%n", mbps(target, ms), ms);
        t0 = System.nanoTime();
        try (InputStream in = new BufferedInputStream(new FileInputStream(v3))) {
            VaultReader.VaultInfo idx = VaultReader.readIndex(in, null);
            try (InputStream in2 = new BufferedInputStream(new FileInputStream(v3))) {
                VaultReader.restoreSelected(in2, idx.entries, sel, factory, null, pw);
            }
        }
        ms = (System.nanoTime() - t0) / 1000000;
        System.out.printf("vault v3(enc) RESTORE (index+restore): %.1f MB/s (%d ms)%n", mbps(target, ms), ms);
        System.out.println("BENCH DONE");
    }
}
