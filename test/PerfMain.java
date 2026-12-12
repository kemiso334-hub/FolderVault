import android.content.ContentResolver;
import android.net.Uri;

import com.shiati.foldervault.VaultEntry;
import com.shiati.foldervault.VaultReader;
import com.shiati.foldervault.VaultWriter;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Random;

/**
 * اختبار أداء مقاس: آلاف الملفات وأحجام مختلفة.
 * يقيس زمن الفهرسة/التجزئة، الكتابة، التحقق، والاستعادة (بتمريرة واحدة)،
 * والسرعة (MB/s)، واستهلاك الذاكرة التقريبي — بأرقام مطبوعة.
 */
public class PerfMain {

    static long usedHeapKb() {
        System.gc();
        Runtime r = Runtime.getRuntime();
        return (r.totalMemory() - r.freeMemory()) / 1024;
    }

    static byte[] sha256File(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        InputStream in = new FileInputStream(f);
        try {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        } finally { in.close(); }
        return md.digest();
    }

    static byte[] sha256Uri(Uri u) throws Exception {
        String s = u.toString();
        if (s.startsWith("file://")) s = s.substring("file://".length());
        return sha256File(new File(s));
    }

    static void deleteRecursively(Path p) {
        if (p == null || !Files.exists(p)) return;
        try {
            Files.walk(p).sorted(Comparator.reverseOrder()).forEach(f -> {
                try { Files.delete(f); } catch (Exception ignored) {}
            });
        } catch (Exception ignored) {}
    }

    static void writeRandom(Path p, int sizeBytes, long seed) throws Exception {
        Files.createDirectories(p.getParent());
        Random rnd = new Random(seed);
        byte[] buf = new byte[65536];
        OutputStream out = new FileOutputStream(p.toFile());
        try {
            int remaining = sizeBytes;
            while (remaining > 0) {
                int chunk = Math.min(buf.length, remaining);
                rnd.nextBytes(buf);
                out.write(buf, 0, chunk);
                remaining -= chunk;
            }
        } finally { out.close(); }
    }

    static void walk(Path dir, String rel, ArrayList<VaultEntry> out) throws Exception {
        File[] kids = dir.toFile().listFiles();
        if (kids == null) return;
        Arrays.sort(kids, new Comparator<File>() {
            public int compare(File a, File b) { return a.getName().compareTo(b.getName()); }
        });
        for (File k : kids) {
            String childRel = rel.isEmpty() ? k.getName() : rel + "/" + k.getName();
            if (k.isDirectory()) {
                out.add(new VaultEntry(true, childRel, 0, null, k.lastModified()));
                walk(k.toPath(), childRel, out);
            } else {
                out.add(new VaultEntry(false, childRel, k.length(), null, k.lastModified(),
                        Uri.parse("file://" + k.getAbsolutePath())));
            }
        }
    }

    static String mbps(long bytes, long ms) {
        if (ms <= 0) return "∞";
        double mb = bytes / (1024.0 * 1024.0);
        double sec = ms / 1000.0;
        return String.format("%.1f MB/s", mb / sec);
    }

    public static void main(String[] args) throws Exception {
        Path base = new File("FolderVault/perf-work").toPath();
        deleteRecursively(base);
        Files.createDirectories(base);
        System.out.println("workspace: " + base);

        // توليد الشجرة: آلاف الملفات الصغيرة + أحجام متوسطة وكبيرة
        Path src = base.resolve("src");
        long t0 = System.currentTimeMillis();
        for (int i = 0; i < 2000; i++) {
            writeRandom(src.resolve("many/f" + i + ".dat"), 2048, 1000 + i);
        }
        for (int i = 0; i < 100; i++) {
            writeRandom(src.resolve("mid/m" + i + ".bin"), 100 * 1024, 5000 + i);
        }
        for (int i = 0; i < 5; i++) {
            writeRandom(src.resolve("big/b" + i + ".bin"), 10 * 1024 * 1024, 9000 + i);
        }
        writeRandom(src.resolve("huge.bin"), 30 * 1024 * 1024, 4242);
        Files.createDirectories(src.resolve("emptydir"));
        long genMs = System.currentTimeMillis() - t0;

        ContentResolver resolver = new ContentResolver();

        // فهرسة
        long heapBefore = usedHeapKb();
        t0 = System.currentTimeMillis();
        ArrayList<VaultEntry> entries = new ArrayList<VaultEntry>();
        walk(src, "", entries);
        long totalOrig = 0;
        int fileCount = 0;
        for (VaultEntry e : entries) {
            if (!e.isFolder) { totalOrig += e.size; fileCount++; }
        }
        long indexMs = System.currentTimeMillis() - t0;
        System.out.println("entries=" + entries.size() + " files=" + fileCount
                + " totalMB=" + String.format("%.1f", totalOrig / (1024.0 * 1024.0))
                + " | generate=" + genMs + "ms index=" + indexMs + "ms heapKb=" + usedHeapKb());

        // تجزئة (قراءة أولى)
        t0 = System.currentTimeMillis();
        for (VaultEntry e : entries) {
            if (!e.isFolder) e.sha256 = sha256Uri(e.sourceUri);
        }
        long hashMs = System.currentTimeMillis() - t0;
        System.out.println("hashing: " + hashMs + "ms (" + mbps(totalOrig, hashMs) + ") heapKb=" + usedHeapKb());

        // كتابة النسخة
        Path vault = base.resolve("out/perf.fvault");
        Files.createDirectories(vault.getParent());
        t0 = System.currentTimeMillis();
        OutputStream out = new FileOutputStream(vault.toFile());
        VaultWriter.VaultStats stats;
        try {
            stats = VaultWriter.writeVault(resolver, out, entries, null);
        } finally { out.close(); }
        long writeMs = System.currentTimeMillis() - t0;
        long vaultSize = vault.toFile().length();
        System.out.println("write: " + writeMs + "ms (" + mbps(totalOrig, writeMs) + ")"
                + " vaultMB=" + String.format("%.1f", vaultSize / (1024.0 * 1024.0))
                + " heapKb=" + usedHeapKb());
        if (stats.fileCount != fileCount) throw new AssertionError("file count mismatch");

        // تحقق كامل بدون استعادة (القراءة الثانية)
        t0 = System.currentTimeMillis();
        VaultReader.VaultInfo info;
        InputStream in = new FileInputStream(vault.toFile());
        try { info = VaultReader.readAndVerify(in, null); } finally { in.close(); }
        long verifyMs = System.currentTimeMillis() - t0;
        System.out.println("verify: " + verifyMs + "ms (" + mbps(totalOrig, verifyMs) + ")"
                + " fullyValid=" + info.fullyValid + " heapKb=" + usedHeapKb());
        if (!info.fullyValid) throw new AssertionError("verify failed: " + info.errorMessage);

        // استعادة الكل بتمريرة واحدة إلى مجلد جديد
        final Path dest = base.resolve("restored");
        Files.createDirectories(dest);
        // إنشاء المجلدات (كما في VaultManager)
        for (VaultEntry e : info.entries) {
            if (e.isFolder) Files.createDirectories(dest.resolve(e.relativePath));
        }
        HashSet<Integer> selected = new HashSet<Integer>();
        for (int i = 0; i < info.entries.size(); i++) {
            if (!info.entries.get(i).isFolder) selected.add(i);
        }
        VaultReader.OutputFactory factory = new VaultReader.OutputFactory() {
            public OutputStream openOutput(VaultEntry entry) throws java.io.IOException {
                Path f = dest.resolve(entry.relativePath);
                Files.createDirectories(f.getParent());
                return new FileOutputStream(f.toFile());
            }
            public void discard(VaultEntry entry) {
                try { Files.deleteIfExists(dest.resolve(entry.relativePath)); } catch (Exception ignored) {}
            }
        };
        t0 = System.currentTimeMillis();
        InputStream vin = new FileInputStream(vault.toFile());
        int restored;
        try {
            restored = VaultReader.restoreSelected(vin, info.entries, selected, factory, null);
        } finally { vin.close(); }
        long restoreMs = System.currentTimeMillis() - t0;
        System.out.println("restore(single-pass): " + restoreMs + "ms (" + mbps(totalOrig, restoreMs) + ")"
                + " restored=" + restored + " heapKb=" + usedHeapKb());
        if (restored != fileCount) throw new AssertionError("restored count mismatch");

        // مقارنة SHA-256 بعينة (أول ملف، كل 997، أكبر ملف)
        int checked = 0;
        for (int i = 0; i < info.entries.size(); i++) {
            VaultEntry e = info.entries.get(i);
            if (e.isFolder) continue;
            boolean sample = (checked % 997 == 0) || e.relativePath.equals("huge.bin");
            if (!sample) { checked++; continue; }
            byte[] a = sha256File(src.resolve(e.relativePath).toFile());
            byte[] b = sha256File(dest.resolve(e.relativePath).toFile());
            if (!Arrays.equals(a, b)) throw new AssertionError("SHA mismatch: " + e.relativePath);
            checked++;
        }
        boolean emptyDirOk = Files.isDirectory(dest.resolve("emptydir"));
        long heapAfter = usedHeapKb();

        System.out.println("SUMMARY files=" + fileCount + " totalMB=" + String.format("%.1f", totalOrig / (1024.0 * 1024.0))
                + " write=" + writeMs + "ms verify=" + verifyMs + "ms restore=" + restoreMs + "ms"
                + " heapBeforeKb=" + heapBefore + " heapAfterKb=" + heapAfter
                + " emptyDirRestored=" + emptyDirOk);
        System.out.println("PERF & CORRECTNESS CHECKS PASSED");
    }
}
