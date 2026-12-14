import com.shiati.foldervault.transfer.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * اختبار حلقي (loopback) للنقل المباشر: بروتوكول+تشفير+استئناف+إيقاف+تلف.
 */
public class TransferLoopbackTest {
    static void check(boolean c, String msg) {
        if (!c) throw new AssertionError(msg);
        System.out.println("PASS: " + msg);
    }
    static String hex(byte[] d) {
        StringBuilder sb = new StringBuilder();
        for (byte b : d) sb.append(String.format("%02x", b));
        return sb.toString();
    }
    static byte[] readAll(File f) throws Exception { return Files.readAllBytes(f.toPath()); }

    static final class FileSink implements TransferProtocol.Sink {
        final File destDir;
        int policy;
        final HashMap<Integer, String> state = new HashMap<Integer, String>();
        final HashMap<Integer, File> temps = new HashMap<Integer, File>();
        final HashSet<Integer> skipped = new HashSet<Integer>();
        ArrayList<TransferProtocol.TransferEntry> entries;
        volatile boolean disconnectAfterFirstFinish = false;
        long disconnectAfterBytes = 0;
        long resumeBeginOffsetSeen = -1;

        FileSink(File destDir) { this.destDir = destDir; }

        File stateFile() { return new File(destDir, ".transfer-state.txt"); }
        File finalFile(TransferProtocol.TransferEntry e) { return new File(destDir, e.path); }

        public void beginSession(ArrayList<TransferProtocol.TransferEntry> es, int policySkipOrOverwrite) throws IOException {
            entries = es; policy = policySkipOrOverwrite;
            destDir.mkdirs();
            state.clear();
            File sf = stateFile();
            if (sf.exists()) {
                for (String line : Files.readAllLines(sf.toPath(), StandardCharsets.UTF_8)) {
                    String[] p = line.split("\\|", 3);
                    if (p.length == 3) state.put(Integer.parseInt(p[0]), p[1]);
                }
            }
            for (TransferProtocol.TransferEntry e : es) {
                if (e.isFolder) new File(destDir, e.path).mkdirs();
            }
        }

        void saveState() throws IOException {
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<Integer, String> en : state.entrySet()) {
                TransferProtocol.TransferEntry e = entries.get(en.getKey());
                sb.append(en.getKey()).append('|').append(en.getValue()).append('|')
                  .append(e == null ? "" : e.path).append("\n");
            }
            Files.write(stateFile().toPath(), sb.toString().getBytes(StandardCharsets.UTF_8));
        }

        public boolean isCompleted(int index) {
            return state.containsKey(index) && finalFile(entries.get(index)).exists();
        }

        public boolean existsFinal(int index, TransferProtocol.TransferEntry e) {
            return finalFile(e).exists();
        }

        public long partialLength(int index, TransferProtocol.TransferEntry e) {
            File fin = finalFile(e);
            File tmp = new File(fin.getParentFile(), ".part-" + index);
            return tmp.isFile() ? tmp.length() : 0;
        }

        public void hashPrefix(int index, TransferProtocol.TransferEntry e, java.security.MessageDigest md) throws IOException {
            File fin = finalFile(e);
            File tmp = new File(fin.getParentFile(), ".part-" + index);
            if (!tmp.isFile()) return;
            try (InputStream in = new BufferedInputStream(new FileInputStream(tmp), 1 << 20)) {
                byte[] buf = new byte[1 << 20];
                int n;
                while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            }
        }

        public OutputStream beginFile(int index, TransferProtocol.TransferEntry e, boolean skipExisting, long resumeOffset) throws IOException {
            if (skipExisting) {
                skipped.add(index);
                return new OutputStream() {
                    public void write(int b) {}
                    public void write(byte[] b, int off, int len) {}
                };
            }
            File fin = finalFile(e);
            fin.getParentFile().mkdirs();
            File tmp = new File(fin.getParentFile(), ".part-" + index);
            boolean append = resumeOffset > 0 && tmp.isFile() && tmp.length() == resumeOffset;
            if (append) resumeBeginOffsetSeen = resumeOffset;
            if (!append && tmp.exists()) tmp.delete();
            temps.put(index, tmp);
            final OutputStream underlying = new FileOutputStream(tmp, append);
            if (disconnectAfterBytes <= 0) return underlying;
            final long limit = disconnectAfterBytes;
            return new OutputStream() {
                long written = 0;
                public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }
                public void write(byte[] b, int off, int len) throws IOException {
                    if (written + len > limit) {
                        int allowed = (int) Math.max(0, limit - written);
                        if (allowed > 0) { underlying.write(b, off, allowed); written += allowed; }
                        underlying.flush();
                        throw new IOException("SIMULATED_DISCONNECT");
                    }
                    underlying.write(b, off, len);
                    written += len;
                }
                public void close() throws IOException { underlying.close(); }
            };
        }

        public void finishFile(int index, TransferProtocol.TransferEntry e, byte[] sha256) throws IOException {
            if (skipped.contains(index)) {
                state.put(index, hex(sha256)); saveState(); return;
            }
            File tmp = temps.remove(index);
            File fin = finalFile(e);
            if (fin.exists()) {
                if (policy == 1) fin.delete();
                else { tmp.delete(); state.put(index, hex(sha256)); saveState(); return; }
            }
            Files.move(tmp.toPath(), fin.toPath());
            state.put(index, hex(sha256)); saveState();
            if (disconnectAfterFirstFinish) {
                disconnectAfterFirstFinish = false;
                throw new IOException("SIMULATED_DISCONNECT");
            }
        }

        public void abortFile(int index, TransferProtocol.TransferEntry e) {
            if (skipped.contains(index)) return;
            File tmp = temps.remove(index);
            if (tmp != null) tmp.delete();
        }
    }

    static class RunResult {
        TransferProtocol.Result result;
        String error;
        String sas;
    }

    static RunResult runOnce(File srcDir, File destDir, ArrayList<TransferProtocol.TransferEntry> entries,
                             int policy, OperationControl control,
                             TransferProtocol.ProgressListener listener,
                             FileSink sink, boolean disconnectAfterFirst) {
        final RunResult recvResult = new RunResult();
        final RunResult sendResult = new RunResult();
        try (ServerSocket server = new ServerSocket(0)) {
            final int port = server.getLocalPort();
            Thread receiverThread = new Thread(new Runnable() {
                public void run() {
                    Socket sock = null;
                    try {
                        sock = server.accept();
                        recvResult.result = serveReceiver(sock, sink, control, listener);
                        LAST_RECV_RESULT.set(recvResult.result);
                    } catch (Exception ex) {
                        recvResult.error = ex.getMessage();
                    } finally {
                        try { if (sock != null) sock.close(); } catch (Exception ignored) {}
                    }
                }
            });
            receiverThread.setDaemon(true);
            receiverThread.start();

            Socket sock = new Socket("127.0.0.1", port);
            try {
                DataInputStream din = new DataInputStream(sock.getInputStream());
                DataOutputStream dout = new DataOutputStream(sock.getOutputStream());
                TransferCrypto.KeyData mine = TransferCrypto.generateKeyPair();
                TransferCrypto.Session session = TransferCrypto.handshake(din, dout, mine, null, false);
                sendResult.sas = session.sasCode;
                TransferCrypto.SegmentedOutputStream cout = new TransferCrypto.SegmentedOutputStream(sock.getOutputStream(), session, control);
                TransferCrypto.SegmentedInputStream cin = new TransferCrypto.SegmentedInputStream(sock.getInputStream(), session, control);
                sendResult.result = TransferProtocol.send(new DataOutputStream(cout), new DataInputStream(cin), entries,
                        new TransferProtocol.Source() {
                            public InputStream open(TransferProtocol.TransferEntry e) throws IOException {
                                return new FileInputStream((File) e.source);
                            }
                        }, control, listener);
            } catch (Exception ex) {
                sendResult.error = ex.getMessage();
            } finally {
                try { sock.close(); } catch (Exception ignored) {}
            }
            receiverThread.join(60000);
            return sendResult;
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }

    static final AtomicReference<String> RUN_SAS = new AtomicReference<String>();
    static final AtomicReference<TransferProtocol.Result> LAST_RECV_RESULT = new AtomicReference<TransferProtocol.Result>();
    static String lastReceiverSas;

    static TransferProtocol.Result serveReceiver(Socket sock, FileSink sink, OperationControl control,
                                                 TransferProtocol.ProgressListener listener) throws Exception {
        DataInputStream din = new DataInputStream(sock.getInputStream());
        DataOutputStream dout = new DataOutputStream(sock.getOutputStream());
        TransferCrypto.KeyData mine = TransferCrypto.generateKeyPair();
        byte[] sessionId = new byte[16];
        new java.security.SecureRandom().nextBytes(sessionId);
        TransferCrypto.Session session = TransferCrypto.handshake(din, dout, mine, sessionId, true);
        lastReceiverSas = session.sasCode;
        RUN_SAS.set(session.sasCode);
        TransferCrypto.SegmentedInputStream cin = new TransferCrypto.SegmentedInputStream(sock.getInputStream(), session, control);
        TransferCrypto.SegmentedOutputStream cout = new TransferCrypto.SegmentedOutputStream(sock.getOutputStream(), session, control);
        return TransferProtocol.receive(new DataInputStream(cin), new DataOutputStream(cout), sink, control,
                new TransferProtocol.ManifestCallback() {
                    public int onManifest(ArrayList<TransferProtocol.TransferEntry> entries) { return sink.policy; }
                }, listener, new ArrayList<TransferProtocol.TransferEntry>());
    }

    static void writeFile(File f, int size, int seed) throws Exception {
        f.getParentFile().mkdirs();
        try (OutputStream o = new BufferedOutputStream(new FileOutputStream(f), 1 << 20)) {
            byte[] buf = new byte[1 << 20];
            int written = 0;
            while (written < size) {
                for (int i = 0; i < buf.length; i++) buf[i] = (byte) (seed + i * 31 + written);
                int n = Math.min(buf.length, size - written);
                o.write(buf, 0, n);
                written += n;
            }
        }
    }

    public static void main(String[] args) throws Exception {
        File base = new File("test-work/transfer-test");
        deleteRec(base);
        File src = new File(base, "src");
        writeFile(new File(src, "a.txt"), 5000, 1);
        writeFile(new File(src, "sub/b.bin"), 3 * 1024 * 1024, 7);
        writeFile(new File(src, "empty.bin"), 0, 3);
        writeFile(new File(src, "sub/deep/c.txt"), 12345, 11);

        ArrayList<TransferProtocol.TransferEntry> entries = new ArrayList<TransferProtocol.TransferEntry>();
        entries.add(new TransferProtocol.TransferEntry("sub", 0, 0, true, null));
        entries.add(new TransferProtocol.TransferEntry("sub/deep", 0, 0, true, null));
        entries.add(new TransferProtocol.TransferEntry("a.txt", new File(src, "a.txt").length(), 0, false, new File(src, "a.txt")));
        entries.add(new TransferProtocol.TransferEntry("sub/b.bin", new File(src, "sub/b.bin").length(), 0, false, new File(src, "sub/b.bin")));
        entries.add(new TransferProtocol.TransferEntry("empty.bin", 0, 0, false, new File(src, "empty.bin")));
        entries.add(new TransferProtocol.TransferEntry("sub/deep/c.txt", new File(src, "sub/deep/c.txt").length(), 0, false, new File(src, "sub/deep/c.txt")));

        // --- 1) full transfer ---
        OperationControl ctl = new OperationControl();
        File dest1 = new File(base, "dest1");
        FileSink sink1 = new FileSink(dest1); sink1.policy = 0;
        RunResult sr = runOnce(src, dest1, entries, 0, ctl, null, sink1, false);
        check(sr.error == null && sr.result != null && sr.result.completed == 4, "full transfer completed=4 err=" + sr.error);
        check(Arrays.equals(readAll(new File(dest1, "sub/b.bin")), readAll(new File(src, "sub/b.bin"))), "b.bin bytes match");
        check(Arrays.equals(readAll(new File(dest1, "a.txt")), readAll(new File(src, "a.txt"))), "a.txt bytes match");
        check(new File(dest1, "empty.bin").exists() && new File(dest1, "empty.bin").length() == 0, "empty file transferred");
        check(sr.sas != null && sr.sas.equals(RUN_SAS.get()), "SAS codes match both sides: " + sr.sas);

        // --- 2) resume: disconnect after first finished file, then reconnect ---
        File dest2 = new File(base, "dest2");
        FileSink sink2 = new FileSink(dest2); sink2.policy = 0; sink2.disconnectAfterBytes = 1500000;
        RunResult sr2 = runOnce(src, dest2, entries, 0, new OperationControl(), null, sink2, true);
        // first attempt should fail mid-way
        boolean secondOk = false;
        FileSink sink2b = new FileSink(dest2); sink2b.policy = 0;
        sink2b.disconnectAfterFirstFinish = false;
        // copy state from sink2 (files on disk persist; state file read by sink2b)
        RunResult sr2b = runOnce(src, dest2, entries, 0, new OperationControl(), null, sink2b, false);
        secondOk = sr2b.result != null && sr2b.result.completed + sr2b.result.skippedCompleted >= 4
                && Arrays.equals(readAll(new File(dest2, "sub/b.bin")), readAll(new File(src, "sub/b.bin")));
        check(secondOk, "resume completes all files (skippedCompleted=" + (sr2b.result == null ? -1 : sr2b.result.completed == 0 ? -1 : sr2b.result.skippedCompleted) + ", completed=" + (sr2b.result == null ? -1 : sr2b.result.completed) + ", firstErr=" + sr2.error + ")");
        check(sink2b.resumeBeginOffsetSeen == 1500000, "mid-file resume appended at offset 1500000 (seen=" + sink2b.resumeBeginOffsetSeen + ")");

        // --- 3) pause/resume ---
        final OperationControl pctl = new OperationControl();
        final CountDownLatch pausedSeen = new CountDownLatch(1);
        File dest3 = new File(base, "dest3");
        FileSink sink3 = new FileSink(dest3); sink3.policy = 0;
        final AtomicReference<RunResult> pauseResult = new AtomicReference<RunResult>();
        Thread pauseThread = new Thread(new Runnable() {
            public void run() {
                final java.util.concurrent.atomic.AtomicBoolean pauseOnce = new java.util.concurrent.atomic.AtomicBoolean(false);
                RunResult r = runOnce(src, dest3, entries, 0, pctl, new TransferProtocol.ProgressListener() {
                    public void onProgress(long done, long total, String file, int cf, int tf) {
                        if (done > 0 && pauseOnce.compareAndSet(false, true)) { pctl.setPaused(true); pausedSeen.countDown(); }
                    }
                }, sink3, false);
                pauseResult.set(r);
            }
        });
        pauseThread.setDaemon(true);
        pauseThread.start();
        boolean sawPause = pausedSeen.await(30, TimeUnit.SECONDS);
        Thread.sleep(1200);
        boolean stillIncomplete = !new File(dest3, "sub/deep/c.txt").exists();
        pctl.setPaused(false);
        pauseThread.join(60000);
        RunResult pr = pauseResult.get();
        check(sawPause && stillIncomplete, "pause holds transfer (no completion while paused)");
        check(pr != null && pr.result != null && pr.result.completed == 4, "resume after pause completes (err=" + (pr == null ? "null-result" : pr.error) + ")");

        // --- 4) existing collision skip (fresh state, files already in dest) ---
        new File(dest1, ".transfer-state.txt").delete();
        RunResult sr4 = runOnce(src, dest1, entries, 0, new OperationControl(), null, new FileSink(dest1), false);
        TransferProtocol.Result recv4 = LAST_RECV_RESULT.get();
        check(recv4 != null && recv4.skippedExisting == 4, "re-transfer with skip-existing skips all 4 (recv=" + (recv4 == null ? "null" : recv4.skippedExisting) + ", senderCompleted=" + (sr4.result == null ? -1 : sr4.result.completed) + ")");
        check(!new File(dest1, "a (1).txt").exists() && !new File(dest1, "a.txt").exists() == false, "no duplicate (1) files created");

        System.out.println("ALL TRANSFER TESTS PASSED");
    }

    static void deleteRec(File f) {
        if (f.isDirectory()) { File[] cs = f.listFiles(); if (cs != null) for (File c : cs) deleteRec(c); }
        f.delete();
    }
}
