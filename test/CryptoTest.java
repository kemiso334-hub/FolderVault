import com.shiati.foldervault.*;
import android.content.ContentResolver;
import android.net.Uri;
import java.io.*;
import java.util.*;

public class CryptoTest {
    static void check(boolean c, String msg) { if (!c) throw new AssertionError(msg); System.out.println("PASS: " + msg); }
    static int writtenCount(File dir) { int n=0; File[] fs=dir.listFiles(); if(fs!=null) for(File f:fs){ if(f.isFile()) n++; else n+=writtenCount(f);} return n; }
    public static void main(String[] args) throws Exception {
        File base = new File("test-work/crypto-test");
        File src = new File(base, "src"); src.mkdirs();
        File f1 = new File(src, "hello.txt");
        try (FileOutputStream o = new FileOutputStream(f1)) { o.write("hello vault world".getBytes("UTF-8")); }
        File f2 = new File(src, "data.bin");
        try (FileOutputStream o = new FileOutputStream(f2)) { byte[] b=new byte[1024*1024]; for(int i=0;i<b.length;i++) b[i]=(byte)(i*31); o.write(b); }
        ArrayList<VaultEntry> entries = new ArrayList<VaultEntry>();
        entries.add(new VaultEntry(false, "hello.txt", f1.length(), null, f1.lastModified(), Uri.parse("file://" + f1.getAbsolutePath())));
        entries.add(new VaultEntry(false, "data.bin", f2.length(), null, f2.lastModified(), Uri.parse("file://" + f2.getAbsolutePath())));
        ContentResolver resolver = new ContentResolver();
        char[] pw = "correct horse battery staple".toCharArray();

        // v3 write
        File vault = new File(base, "enc.fvault");
        try (OutputStream out = new FileOutputStream(vault)) {
            VaultWriter.writeVault(resolver, out, entries, null, pw);
        }
        System.out.println("encrypted vault bytes=" + vault.length() + " (plain sum=" + (f1.length()+f2.length()) + ")");

        VaultReader.VaultInfo info;
        try (InputStream in = new FileInputStream(vault)) { info = VaultReader.readIndex(in, null); }
        check(info.fullyValid && info.fileCount == 2, "v3 index parses without password");

        try (InputStream in = new FileInputStream(vault)) { info = VaultReader.readAndVerify(in, null, pw); }
        check(info.fullyValid, "v3 verify with correct password");

        try (InputStream in = new FileInputStream(vault)) { info = VaultReader.readAndVerify(in, null, "wrong".toCharArray()); }
        check(!info.fullyValid, "v3 verify with WRONG password rejected");

        try (InputStream in = new FileInputStream(vault)) { info = VaultReader.readAndVerify(in, null, null); }
        check(!info.fullyValid && info.errorMessage != null && info.errorMessage.contains("مشفرة"), "v3 without password rejected with clear message");

        // restore correct
        try (InputStream in = new FileInputStream(vault)) { info = VaultReader.readIndex(in, null); }
        final File outDir = new File(base, "restored-ok"); outDir.mkdirs();
        HashSet<Integer> sel = new HashSet<Integer>();
        for (int i=0;i<info.entries.size();i++) if(!info.entries.get(i).isFolder) sel.add(i);
        VaultReader.OutputFactory factory = new VaultReader.OutputFactory() {
            public OutputStream openOutput(VaultEntry e) throws IOException { File f=new File(outDir,e.relativePath); f.getParentFile().mkdirs(); return new FileOutputStream(f); }
            public void discard(VaultEntry e) { new File(outDir,e.relativePath).delete(); }
        };
        int restored;
        try (InputStream in = new FileInputStream(vault)) { restored = VaultReader.restoreSelected(in, info.entries, sel, factory, null, pw); }
        check(restored == 2, "v3 restore count");
        check(Arrays.equals(readAll(new File(outDir,"hello.txt")), readAll(f1)), "v3 hello.txt bytes match");
        check(Arrays.equals(readAll(new File(outDir,"data.bin")), readAll(f2)), "v3 data.bin bytes match");

        // restore wrong password: all discarded, exception, no files left
        final File outDir2 = new File(base, "restored-wrong"); outDir2.mkdirs();
        VaultReader.OutputFactory factory2 = new VaultReader.OutputFactory() {
            public OutputStream openOutput(VaultEntry e) throws IOException { File f=new File(outDir2,e.relativePath); f.getParentFile().mkdirs(); return new FileOutputStream(f); }
            public void discard(VaultEntry e) { new File(outDir2,e.relativePath).delete(); }
        };
        boolean threw=false;
        try (InputStream in = new FileInputStream(vault)) { VaultReader.restoreSelected(in, info.entries, sel, factory2, null, "wrong".toCharArray()); }
        catch (Exception ex) { threw=true; }
        check(threw && writtenCount(outDir2)==0, "v3 wrong-password restore discards everything");

        // corrupt one ciphertext byte in the middle -> only that file fails
        byte[] bytes = readAll(vault);
        int mid = bytes.length/2;
        bytes[mid] ^= 0xFF;
        File corrupt = new File(base, "enc-corrupt.fvault");
        try (OutputStream o = new FileOutputStream(corrupt)) { o.write(bytes); }
        final File outDir3 = new File(base, "restored-corrupt"); outDir3.mkdirs();
        VaultReader.OutputFactory factory3 = new VaultReader.OutputFactory() {
            public OutputStream openOutput(VaultEntry e) throws IOException { File f=new File(outDir3,e.relativePath); f.getParentFile().mkdirs(); return new FileOutputStream(f); }
            public void discard(VaultEntry e) { new File(outDir3,e.relativePath).delete(); }
        };
        String corruptMsg=null;
        try (InputStream in = new FileInputStream(corrupt)) {
            VaultReader.VaultInfo ci = VaultReader.readIndex(in, null);
            try (InputStream in2 = new FileInputStream(corrupt)) {
                VaultReader.restoreSelected(in2, ci.entries, sel, factory3, null, pw);
            }
        } catch (Exception ex) { corruptMsg = ex.getMessage(); }
        int left = writtenCount(outDir3);
        check(corruptMsg != null && left == 1, "v3 single-byte corruption: 1 file kept, 1 discarded (left=" + left + ", msg=" + corruptMsg + ")");

        // v2 plain roundtrip (no password)
        File vault2 = new File(base, "plain.fvault");
        try (OutputStream out = new FileOutputStream(vault2)) {
            VaultWriter.writeVault(resolver, out, entries, null);
        }
        try (InputStream in = new FileInputStream(vault2)) { info = VaultReader.readAndVerify(in, null); }
        check(info.fullyValid && info.formatVersion == 2, "v2 plain verify");
        final File outDir4 = new File(base, "restored-v2"); outDir4.mkdirs();
        VaultReader.OutputFactory factory4 = new VaultReader.OutputFactory() {
            public OutputStream openOutput(VaultEntry e) throws IOException { File f=new File(outDir4,e.relativePath); f.getParentFile().mkdirs(); return new FileOutputStream(f); }
            public void discard(VaultEntry e) { new File(outDir4,e.relativePath).delete(); }
        };
        int restored2;
        try (InputStream in = new FileInputStream(vault2)) {
            VaultReader.VaultInfo idx2 = VaultReader.readIndex(in, null);
            try (InputStream in2 = new FileInputStream(vault2)) {
                restored2 = VaultReader.restoreSelected(in2, idx2.entries, sel, factory4, null);
            }
        }
        check(restored2 == 2 && Arrays.equals(readAll(new File(outDir4,"data.bin")), readAll(f2)), "v2 plain restore bytes match");
        // v2 extract single file
        boolean okExtract;
        try (InputStream in = new FileInputStream(vault2)) {
            VaultReader.VaultInfo idx3;
            try (InputStream in0 = new FileInputStream(vault2)) { idx3 = VaultReader.readIndex(in0, null); }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            okExtract = VaultReader.extractFileByIndex(in, idx3.entries, 1, bos, null);
            check(okExtract && Arrays.equals(bos.toByteArray(), readAll(f2)), "v2 extractFileByIndex");
        }

        System.out.println("ALL CRYPTO TESTS PASSED");
    }
    static byte[] readAll(File f) throws Exception {
        ByteArrayOutputStream b=new ByteArrayOutputStream();
        try(InputStream in=new FileInputStream(f)){ byte[] buf=new byte[65536]; int n; while((n=in.read(buf))>0) b.write(buf,0,n); }
        return b.toByteArray();
    }
}
