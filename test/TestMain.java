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
import java.util.Random;

/**
 * اختبار منطق .fvault خارج الجهاز: إنشاء نسخة → نقل لموقع آخر → استيراد وتحقق
 * → كشف فساد → استعادة في مجلد جديد → مقارنة SHA-256 مع الأصليات.
 */
public class TestMain {

    static int passed = 0;
    static int failed = 0;

    static void deleteRecursively(Path p) throws Exception {
        if (p == null || !Files.exists(p)) return;
        Files.walk(p).sorted(Comparator.reverseOrder()).forEach(f -> {
            try { Files.delete(f); } catch (Exception ignored) {}
        });
    }

    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS: " + name); }
        else { failed++; System.out.println("FAIL: " + name); }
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

    public static void main(String[] args) throws Exception {
        Path base = new File("FolderVault/test-work").toPath();
        // تنظيف أي تشغيل سابق
        deleteRecursively(base);
        Files.createDirectories(base);
        System.out.println("workspace: " + base);

        // شجرة اختبار
        Path src = base.resolve("src");
        Files.createDirectories(src.resolve("sub/deep"));
        Files.write(src.resolve("a.txt"), "Hello FolderVault\n".getBytes("UTF-8"));
        byte[] bin = new byte[200000];
        new Random(42).nextBytes(bin);
        Files.write(src.resolve("sub/b.bin"), bin);
        Files.write(src.resolve("sub/deep/c.txt"), "deep content 12345".getBytes("UTF-8"));
        Files.write(src.resolve("empty.bin"), new byte[0]);

        ContentResolver resolver = new ContentResolver();

        // 1) فهرسة + hashes
        ArrayList<VaultEntry> entries = new ArrayList<VaultEntry>();
        walk(src, "", entries);
        for (VaultEntry e : entries) {
            if (!e.isFolder) e.sha256 = sha256Uri(e.sourceUri);
        }
        System.out.println("indexed entries=" + entries.size());

        // 2) كتابة النسخة
        Path vault = base.resolve("out/test1.fvault");
        Files.createDirectories(vault.getParent());
        VaultWriter.VaultStats stats;
        OutputStream out = new FileOutputStream(vault.toFile());
        try {
            stats = VaultWriter.writeVault(resolver, out, entries, null);
        } finally { out.close(); }
        System.out.println("stats folders=" + stats.folderCount + " files=" + stats.fileCount
                + " origSize=" + stats.originalTotalSize);
        check("stats counts", stats.folderCount == 2 && stats.fileCount == 4);
        check("stats original size", stats.originalTotalSize == bin.length + 18 + 18);

        // 3) تحقق من الموقع الأصلي (بدون استعادة)
        VaultReader.VaultInfo info1;
        InputStream in1 = new FileInputStream(vault.toFile());
        try { info1 = VaultReader.readAndVerify(in1, null); } finally { in1.close(); }
        check("verify at original location", info1.fullyValid);
        check("info counts match", info1.folderCount == stats.folderCount && info1.fileCount == stats.fileCount);
        check("info original size match", info1.originalTotalSize == stats.originalTotalSize);
        check("header valid", info1.headerValid);
        check("overall valid", info1.overallValid);

        // 4) نقل لموقع آخر (محاكاة فلاش USB) ثم استيراد وتحقق
        Path moved = base.resolve("usb/moved.fvault");
        Files.createDirectories(moved.getParent());
        Files.copy(vault, moved);
        VaultReader.VaultInfo info2;
        InputStream in2 = new FileInputStream(moved.toFile());
        try { info2 = VaultReader.readAndVerify(in2, null); } finally { in2.close(); }
        check("verify after move to USB location", info2.fullyValid);

        // 5) نسخة تالفة يجب اكتشافها
        Path corrupt = base.resolve("corrupt.fvault");
        byte[] bytes = Files.readAllBytes(moved);
        bytes[bytes.length / 2] ^= (byte) 0xFF;
        Files.write(corrupt, bytes);
        VaultReader.VaultInfo info3;
        InputStream in3 = new FileInputStream(corrupt.toFile());
        try { info3 = VaultReader.readAndVerify(in3, null); } finally { in3.close(); }
        check("corruption detected (not fullyValid)", !info3.fullyValid);

        // 6) نسخة ناقصة (اقتطاع) يجب اكتشافها
        Path truncated = base.resolve("truncated.fvault");
        Files.write(truncated, Arrays.copyOf(bytes, bytes.length - 100));
        VaultReader.VaultInfo info4;
        InputStream in4 = new FileInputStream(truncated.toFile());
        try { info4 = VaultReader.readAndVerify(in4, null); } finally { in4.close(); }
        check("truncation detected (not fullyValid)", !info4.fullyValid);

        // 7) استعادة في مجلد جديد ومقارنة SHA-256
        Path dest = base.resolve("restored");
        Files.createDirectories(dest);
        for (int i = 0; i < info2.entries.size(); i++) {
            VaultEntry e = info2.entries.get(i);
            if (e.isFolder) {
                Files.createDirectories(dest.resolve(e.relativePath));
                continue;
            }
            Path outFile = dest.resolve(e.relativePath);
            Files.createDirectories(outFile.getParent());
            boolean ok;
            InputStream vin = new FileInputStream(moved.toFile());
            OutputStream vout = new FileOutputStream(outFile.toFile());
            try {
                ok = VaultReader.extractFileByIndex(vin, info2.entries, i, vout, null);
            } finally { vin.close(); vout.close(); }
            byte[] origSha = sha256File(src.resolve(e.relativePath).toFile());
            byte[] restSha = sha256File(outFile.toFile());
            check("extract+sha256 match: " + e.relativePath, ok && Arrays.equals(origSha, restSha));
        }

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
        System.out.println("ALL HEADLESS FORMAT CHECKS PASSED");
    }
}
