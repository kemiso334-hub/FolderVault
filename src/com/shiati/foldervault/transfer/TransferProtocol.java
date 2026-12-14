package com.shiati.foldervault.transfer;

import java.io.ByteArrayInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;

/**
 * بروتوكول النقل المباشر الإطاري فوق تيار مشفر (انظر TransferCrypto):
 * MANIFEST ← RESUME(المكتمل مسبقاً) ← لكل ملف: FILE_BEGIN ← بايتات خام
 * (بحجم معلن) ← FILE_END(بصمة) ← ACK، ثم DONE.
 * الاستئناف: المستقبل يحتفظ بحالة الملفات المكتملة (Sink)، وعند إعادة
 * الاتصال يرسلها في RESUME فيكمل المرسل الناقص فقط.
 * كل عمليات القراءة/الكتابة تمر عبر OperationControl للإيقاف/الإلغاء.
 */
public final class TransferProtocol {
    private TransferProtocol() {}

    static final int T_MANIFEST = 1;
    static final int T_RESUME = 2;
    static final int T_FILE_BEGIN = 3;
    static final int T_FILE_END = 4;
    static final int T_ACK = 5;
    static final int T_DONE = 6;
    static final int T_ERROR = 7;

    private static final int CHUNK = 1024 * 1024; // 1MB: يطابق مقاطع GCM ويقلل نداءات النظام
    private static final long NOTIFY_INTERVAL_MS = 100;

    /** إدخال نقل واحد (source يعبّئه النشاط: Uri/ملف؛ البروتوكول لا يهمه المصدر). */
    public static class TransferEntry {
        public String path;
        public long size;
        public long modified;
        public boolean isFolder;
        public Object source;
        public byte[] sha256;

        public TransferEntry(String path, long size, long modified, boolean isFolder, Object source) {
            this.path = path;
            this.size = size;
            this.modified = modified;
            this.isFolder = isFolder;
            this.source = source;
        }
    }

    public interface Source {
        InputStream open(TransferEntry e) throws IOException;
    }

    /**
     * وجهة الاستقبال (يُطبقها النشاط فوق SAF، والاختبارات فوق ملفات عادية).
     * beginFile يعيد تيار كتابة (أو تيار إهمال عند التخطي).
     */
    public interface Sink {
        void beginSession(ArrayList<TransferEntry> entries, int policySkipOrOverwrite) throws IOException;
        boolean isCompleted(int index);
        boolean existsFinal(int index, TransferEntry e) throws IOException;
        OutputStream beginFile(int index, TransferEntry e, boolean skipExisting, long resumeOffset) throws IOException;
        void finishFile(int index, TransferEntry e, byte[] sha256) throws IOException;
        void abortFile(int index, TransferEntry e) throws IOException;
        /** حجم الجزء المؤقت المحفوظ من ملف لم يكتمل بعد (لاستئناف داخل الملف). */
        default long partialLength(int index, TransferEntry e) throws IOException { return 0; }
        /** بذرة بصمة الجزء السابق عند الاستئناف: يقرأ المؤقت الحالي ويغذّي md. */
        default void hashPrefix(int index, TransferEntry e, MessageDigest md) throws IOException {}
        /** يُستدعى عند انقطاع الاتصال منتصف ملف: يُحتفظ بالمؤقت (لا يُحذف) لحفظ التقدم. */
        default void pauseFile(int index, TransferEntry e, long receivedTotal) throws IOException {}
    }

    /** يُستدعى بعد استلام المخطط (للحوار عن التصادمات)؛ يعيد 0=تخطي، 1=استبدال. */
    public interface ManifestCallback {
        int onManifest(ArrayList<TransferEntry> entries) throws IOException;
    }

    public interface ProgressListener {
        void onProgress(long doneBytes, long totalBytes, String currentFile, int completedFiles, int totalFiles);
    }

    public static final class Result {
        public int completed;
        public int failed;
        public int skippedCompleted;
        public int skippedExisting;
        public String error;
    }

    // ---------- ترميز الإطارات ----------

    private static void writeFrame(DataOutputStream out, int type, byte[] payload) throws IOException {
        out.writeByte(type);
        out.writeInt(payload.length);
        out.write(payload);
        out.flush();
    }

    private static final class Frame {
        int type;
        byte[] data;
    }

    private static Frame readFrame(DataInputStream in) throws IOException {
        int t = in.read();
        if (t < 0) throw new EOFException("انقطع الاتصال أثناء النقل");
        int len = in.readInt();
        if (len < 0 || len > 64 * 1024 * 1024) throw new IOException("إطار نقل غير صالح الحجم");
        byte[] data = new byte[len];
        in.readFully(data);
        Frame f = new Frame();
        f.type = t;
        f.data = data;
        return f;
    }

    private static byte[] encodeManifest(ArrayList<TransferEntry> entries) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(entries.size());
        for (TransferEntry e : entries) {
            dos.writeByte(e.isFolder ? 1 : 0);
            dos.writeLong(e.size);
            dos.writeLong(e.modified);
            byte[] p = e.path.getBytes("UTF-8");
            dos.writeInt(p.length);
            dos.write(p);
        }
        dos.flush();
        return baos.toByteArray();
    }

    private static ArrayList<TransferEntry> decodeManifest(byte[] data) throws IOException {
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(data));
        int count = dis.readInt();
        if (count < 0 || count > 1000000) throw new IOException("مخطط نقل غير صالح");
        ArrayList<TransferEntry> out = new ArrayList<TransferEntry>(count);
        for (int i = 0; i < count; i++) {
            boolean folder = dis.readByte() != 0;
            long size = dis.readLong();
            long modified = dis.readLong();
            int plen = dis.readInt();
            if (plen < 0 || plen > 1024 * 1024) throw new IOException("مسار نقل غير صالح في المخطط");
            byte[] pb = new byte[plen];
            dis.readFully(pb);
            out.add(new TransferEntry(new String(pb, "UTF-8"), size, modified, folder, null));
        }
        return out;
    }

    private static byte[] encodeInts(int... values) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(values.length);
        for (int v : values) dos.writeInt(v);
        dos.flush();
        return baos.toByteArray();
    }

    private static int[] decodeInts(byte[] data) throws IOException {
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(data));
        int n = dis.readInt();
        if (n < 0 || n > 1000000) throw new IOException("بيانات نقل غير صالحة");
        int[] out = new int[n];
        for (int i = 0; i < n; i++) out[i] = dis.readInt();
        return out;
    }

    private static MessageDigest newMd() throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم", e);
        }
    }

    // ---------- المرسل ----------

    public static Result send(DataOutputStream dout, DataInputStream din,
                              ArrayList<TransferEntry> entries, Source source,
                              OperationControl control, ProgressListener listener)
            throws IOException {
        Result result = new Result();
        writeFrame(dout, T_MANIFEST, encodeManifest(entries));

        Frame resumeFrame = readFrame(din);
        if (resumeFrame.type != T_RESUME) throw new IOException("بروتوكول النقل: رد غير متوقع من المستقبل");
        HashSet<Integer> completed = new HashSet<Integer>();
        int partialIdx = -1;
        long partialBytes = 0;
        {
            DataInputStream rd = new DataInputStream(new ByteArrayInputStream(resumeFrame.data));
            int n = rd.readInt();
            for (int k = 0; k < n; k++) completed.add(rd.readInt());
            if (rd.available() >= 12) {
                partialIdx = rd.readInt();
                partialBytes = rd.readLong();
            }
        }

        long totalBytes = 0;
        int totalFiles = 0;
        for (TransferEntry e : entries) {
            if (!e.isFolder) { totalBytes += e.size; totalFiles++; }
        }
        long doneBytes = 0;
        long lastNotify = System.currentTimeMillis();
        int completedFiles = 0;
        byte[] buf = new byte[CHUNK];

        for (int i = 0; i < entries.size(); i++) {
            TransferEntry e = entries.get(i);
            if (e.isFolder) continue;
            if (completed.contains(i)) {
                result.skippedCompleted++;
                completedFiles++;
                doneBytes += e.size;
                continue;
            }
            control.checkpoint();
            MessageDigest md = newMd();
            long resumeOffset = 0;
            InputStream in = source.open(e);
            if (i == partialIdx && partialBytes > 0 && partialBytes < e.size) {
                // استئناف داخل الملف: بصم الجزء المتخطى محلياً (دون إرساله)
                long toHash = partialBytes;
                boolean prefixOk = true;
                while (toHash > 0) {
                    int wantH = (int) Math.min(CHUNK, toHash);
                    int gotH = 0;
                    while (gotH < wantH) {
                        int n = in.read(buf, gotH, wantH - gotH);
                        if (n < 0) break;
                        gotH += n;
                    }
                    if (gotH < wantH) { prefixOk = false; break; }
                    md.update(buf, 0, gotH);
                    toHash -= gotH;
                }
                if (prefixOk) {
                    resumeOffset = partialBytes;
                } else {
                    // المصدر قصُر عن الجزء المحفوظ: إعادة من الصفر بأمان
                    md.reset();
                    try { in.close(); } catch (IOException ignored) {}
                    in = source.open(e);
                    resumeOffset = 0;
                }
                doneBytes += resumeOffset;
            }
            // FILE_BEGIN: index + size + offset + path
            ByteArrayOutputStream bb = new ByteArrayOutputStream();
            DataOutputStream bd = new DataOutputStream(bb);
            bd.writeInt(i);
            bd.writeLong(e.size);
            bd.writeLong(resumeOffset);
            byte[] pb = e.path.getBytes("UTF-8");
            bd.writeInt(pb.length);
            bd.write(pb);
            bd.flush();
            writeFrame(dout, T_FILE_BEGIN, bb.toByteArray());

            long remaining = e.size - resumeOffset;
            try {
                while (remaining > 0) {
                    control.checkpoint();
                    int want = (int) Math.min(CHUNK, remaining);
                    int got = 0;
                    while (got < want) {
                        int n = in.read(buf, got, want - got);
                        if (n < 0) break;
                        got += n;
                    }
                    if (got < want) throw new IOException("انتهى مصدر الملف قبل اكتماله: " + e.path);
                    md.update(buf, 0, want);
                    dout.write(buf, 0, want);
                    remaining -= want;
                    doneBytes += want;
                    long now = System.currentTimeMillis();
                    if (listener != null && now - lastNotify >= NOTIFY_INTERVAL_MS) {
                        listener.onProgress(doneBytes, totalBytes, e.path, completedFiles, totalFiles);
                        lastNotify = now;
                    }
                }
            } finally {
                try { in.close(); } catch (IOException ignored) {}
            }
            dout.flush();
            byte[] sha = md.digest();
            e.sha256 = sha;
            ByteArrayOutputStream eb = new ByteArrayOutputStream();
            DataOutputStream ed = new DataOutputStream(eb);
            ed.writeInt(i);
            ed.write(sha);
            ed.flush();
            writeFrame(dout, T_FILE_END, eb.toByteArray());

            Frame ack = readFrame(din);
            int status = 1;
            if (ack.type == T_ACK && ack.data.length >= 5) {
                DataInputStream ad = new DataInputStream(new ByteArrayInputStream(ack.data));
                ad.readInt();
                status = ad.readByte();
            }
            if (status == 0) {
                result.completed++;
                completedFiles++;
            } else {
                result.failed++;
            }
            if (listener != null) {
                listener.onProgress(doneBytes, totalBytes, e.path, completedFiles, totalFiles);
                lastNotify = System.currentTimeMillis();
            }
        }
        writeFrame(dout, T_DONE, encodeInts(result.failed));
        return result;
    }

    // ---------- المستقبل ----------

    public static Result receive(DataInputStream din, DataOutputStream dout,
                                 Sink sink, OperationControl control,
                                 ManifestCallback manifestCallback,
                                 ProgressListener listener,
                                 ArrayList<TransferEntry> manifestOut)
            throws IOException {
        Result result = new Result();
        Frame mf = readFrame(din);
        if (mf.type != T_MANIFEST) throw new IOException("بروتوكول النقل: مخطط غير متوقع");
        ArrayList<TransferEntry> entries = decodeManifest(mf.data);
        if (manifestOut != null) manifestOut.addAll(entries);

        int policy = manifestCallback != null ? manifestCallback.onManifest(entries) : 0;
        sink.beginSession(entries, policy);

        ArrayList<Integer> completedList = new ArrayList<Integer>();
        long totalBytes = 0;
        int totalFiles = 0;
        long doneBytes = 0;
        for (int i = 0; i < entries.size(); i++) {
            TransferEntry e = entries.get(i);
            if (!e.isFolder) {
                totalBytes += e.size;
                totalFiles++;
                if (sink.isCompleted(i)) {
                    completedList.add(i);
                    doneBytes += e.size;
                }
            }
        }
        result.skippedCompleted = completedList.size();
        int partialIdx = -1;
        long partialBytes = 0;
        for (int i = 0; i < entries.size(); i++) {
            TransferEntry e = entries.get(i);
            if (e.isFolder || sink.isCompleted(i)) continue;
            long pl = sink.partialLength(i, e);
            if (pl > 0 && pl < e.size) { partialIdx = i; partialBytes = pl; break; }
        }
        {
            ByteArrayOutputStream rb = new ByteArrayOutputStream();
            DataOutputStream rd = new DataOutputStream(rb);
            rd.writeInt(completedList.size());
            for (Integer ci : completedList) rd.writeInt(ci);
            rd.writeInt(partialIdx);
            rd.writeLong(partialBytes);
            rd.flush();
            writeFrame(dout, T_RESUME, rb.toByteArray());
        }

        byte[] buf = new byte[CHUNK];
        long lastNotify = System.currentTimeMillis();
        int completedFiles = completedList.size();

        while (true) {
            Frame f = readFrame(din);
            if (f.type == T_DONE) break;
            if (f.type == T_ERROR) {
                result.error = new String(f.data, "UTF-8");
                break;
            }
            if (f.type != T_FILE_BEGIN) throw new IOException("بروتوكول النقل: إطار غير متوقع " + f.type);
            DataInputStream bd = new DataInputStream(new ByteArrayInputStream(f.data));
            int idx = bd.readInt();
            long size = bd.readLong();
            long resumeOffset = bd.available() >= 8 ? bd.readLong() : 0;
            int plen = bd.readInt();
            byte[] pb = new byte[plen];
            bd.readFully(pb);
            if (idx < 0 || idx >= entries.size()) throw new IOException("فهرس ملف خارج المخطط");
            TransferEntry e = entries.get(idx);

            boolean skip = policy == 0 && sink.existsFinal(idx, e);
            long actualPartial = resumeOffset > 0 ? sink.partialLength(idx, e) : 0;
            long effectiveOffset = (resumeOffset > 0 && actualPartial == resumeOffset) ? resumeOffset : 0;
            OutputStream out = new BufferedOutputStream(sink.beginFile(idx, e, skip, effectiveOffset), 1024 * 1024);
            MessageDigest md = newMd();
            if (effectiveOffset > 0 && !skip) {
                sink.hashPrefix(idx, e, md);
                doneBytes += effectiveOffset;
            }
            long remaining = size - effectiveOffset;
            long receivedThisSession = 0;
            boolean streamOk = true;
            try {
                while (remaining > 0) {
                    control.checkpoint();
                    int want = (int) Math.min(CHUNK, remaining);
                    int got = 0;
                    while (got < want) {
                        int n = din.read(buf, got, want - got);
                        if (n < 0) break;
                        got += n;
                    }
                    if (got < want) { streamOk = false; break; }
                    md.update(buf, 0, got);
                    try {
                        out.write(buf, 0, got);
                    } catch (IOException we) {
                        streamOk = false;
                        break;
                    }
                    remaining -= got;
                    receivedThisSession += got;
                    doneBytes += got;
                    long now = System.currentTimeMillis();
                    if (listener != null && now - lastNotify >= NOTIFY_INTERVAL_MS) {
                        listener.onProgress(doneBytes, totalBytes, e.path, completedFiles, totalFiles);
                        lastNotify = now;
                    }
                }
            } finally {
                try { out.close(); } catch (IOException ignored) {}
            }
            if (!streamOk) {
                // انقطاع منتصف ملف: احتفظ بالجزء المؤقت للاستئناف لاحقاً
                sink.pauseFile(idx, e, effectiveOffset + receivedThisSession);
                result.error = "انقطع الاتصال أثناء استقبال: " + e.path + " — يمكن الاستئناف بإعادة الاتصال";
                result.failed++;
                break;
            }
            Frame end = readFrame(din);
            if (end.type != T_FILE_END) throw new IOException("بروتوكول النقل: نهاية ملف مفقودة");
            DataInputStream ed = new DataInputStream(new ByteArrayInputStream(end.data));
            int endIdx = ed.readInt();
            byte[] expectedSha = new byte[32];
            ed.readFully(expectedSha);
            byte[] computed = md.digest();
            ByteArrayOutputStream ab = new ByteArrayOutputStream();
            DataOutputStream ad = new DataOutputStream(ab);
            ad.writeInt(endIdx);
            if (java.util.Arrays.equals(computed, expectedSha)) {
                sink.finishFile(idx, e, computed);
                if (skip) result.skippedExisting++; else result.completed++;
                completedFiles++;
                ad.writeByte(0);
            } else {
                sink.abortFile(idx, e);
                result.failed++;
                ad.writeByte(1);
            }
            ad.flush();
            writeFrame(dout, T_ACK, ab.toByteArray());
            if (listener != null) {
                listener.onProgress(doneBytes, totalBytes, e.path, completedFiles, totalFiles);
                lastNotify = System.currentTimeMillis();
            }
        }
        return result;
    }
}
