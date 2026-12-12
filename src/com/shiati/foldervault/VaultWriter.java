package com.shiati.foldervault;

import android.content.ContentResolver;
import android.net.Uri;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;

/**
 * كاتب ملف .fvault بنمط التدفق (streaming) المحسّن:
 * - مخزن إخراج كبير (256KB) فوق التجزئة لتقليل نداءات النظام.
 * - تقدّم حقيقي بالبايتات (done/total) مخنوق زمنياً لتخفيف ضغط الواجهة والمعالج.
 * - لا يحمل المحتوى كاملاً في RAM أبداً.
 */
public final class VaultWriter {

    private static final int BUFFER_SIZE = 1024 * 1024; // 1MB للنسخ الكبيرة
    private static final long NOTIFY_INTERVAL_MS = 100; // خنق تحديثات الواجهة

    private VaultWriter() {}

    /**
     * إنشاء نسخة احتياطية وكتابتها إلى مخرج SAF بالتدفق.
     */
    public static VaultStats writeVault(ContentResolver resolver, OutputStream out,
                                        ArrayList<VaultEntry> entries,
                                        ProgressListener listener) throws IOException {
        MessageDigest overallDigest;
        try {
            overallDigest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم على هذا الجهاز", e);
        }

        DigestOutputStream digestOut = new DigestOutputStream(out, overallDigest);
        // سلسلة: Data -> Buffered(256KB) -> Digest -> الوجهة. flush() في الأعلى يُفرغ الكل قبل لقطة البصمة.
        DataOutputStream dataOut = new DataOutputStream(new BufferedOutputStream(digestOut, BUFFER_SIZE));

        // حساب الإحصائيات
        int folderCount = 0;
        int fileCount = 0;
        long originalTotalSize = 0;
        for (VaultEntry e : entries) {
            if (e.isFolder) {
                folderCount++;
            } else {
                fileCount++;
                originalTotalSize += e.size;
            }
        }

        long doneBytes = 0;
        long lastNotifyMs = 0;

        // 1. كتابة الرأس (64 بايت)
        byte[] header = buildHeader(folderCount, fileCount, originalTotalSize);
        dataOut.write(header);
        if (listener != null) {
            listener.onProgress(doneBytes, originalTotalSize, "بدء النسخ...");
            lastNotifyMs = System.currentTimeMillis();
        }

        // 2. كتابة entradas المجلدات فقط (بيانات تعريفية بدون محتوى)
        for (VaultEntry e : entries) {
            if (!e.isFolder) continue;
            writeString(dataOut, e.relativePath);
        }

        // 3. كتابة entradas الملفات مع البيانات (بالتدفق)
        byte[] buffer = new byte[BUFFER_SIZE];
        for (VaultEntry e : entries) {
            if (e.isFolder) continue;

            // metadata: path_length + path + size + sha256 + modified_time
            writeString(dataOut, e.relativePath);
            dataOut.writeLong(e.size);
            dataOut.write(e.sha256); // 32 بايت pre-computed
            dataOut.writeLong(e.modifiedTime);

            // data: نسخ المحتوى من sourceUri إلى المخرج عبر التدفق
            if (e.sourceUri == null) {
                throw new IOException("لا يوجد sourceUri للملف: " + e.relativePath);
            }
            InputStream in = null;
            try {
                InputStream rawIn = resolver.openInputStream(e.sourceUri);
                if (rawIn == null) {
                    throw new IOException("لا يمكن فتح تدفق القراءة للملف: " + e.relativePath);
                }
                in = new BufferedInputStream(rawIn, BUFFER_SIZE);
                long remaining = e.size;
                while (remaining > 0) {
                    int toRead = (int) Math.min(BUFFER_SIZE, remaining);
                    int n = in.read(buffer, 0, toRead);
                    if (n < 0) break;
                    dataOut.write(buffer, 0, n);
                    remaining -= n;
                    doneBytes += n;
                    if (listener != null) {
                        long now = System.currentTimeMillis();
                        if (now - lastNotifyMs >= NOTIFY_INTERVAL_MS) {
                            listener.onProgress(doneBytes, originalTotalSize, e.relativePath);
                            lastNotifyMs = now;
                        }
                    }
                }
                if (remaining > 0) {
                    throw new IOException("انتهى التدفق قبل اكتمال الملف: " + e.relativePath);
                }
            } finally {
                if (in != null) {
                    try { in.close(); } catch (IOException ignored) {}
                }
            }
            // إشعار عند حدود الملفات دائماً (حتى للملفات الصغيرة/الفارغة)
            if (listener != null) {
                listener.onProgress(doneBytes, originalTotalSize, e.relativePath);
                lastNotifyMs = System.currentTimeMillis();
            }
        }

        // 4. كتابة التذييل: البصمة الإجمالية تُحسب قبل علامة التذييل
        dataOut.flush(); // تفريغ كامل السلسلة إلى DigestOutputStream قبل اللقطة
        byte[] overallHash = overallDigest.digest();
        digestOut.write(VaultFormat.FOOTER_MAGIC);
        digestOut.write(overallHash);
        digestOut.flush();

        VaultStats stats = new VaultStats();
        stats.folderCount = folderCount;
        stats.fileCount = fileCount;
        stats.originalTotalSize = originalTotalSize;
        stats.creationTime = System.currentTimeMillis();
        return stats;
    }

    private static byte[] buildHeader(int folderCount, int fileCount, long originalTotalSize) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(VaultFormat.HEADER_TOTAL_SIZE);
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write(VaultFormat.MAGIC);                       // 4 بايت
        dos.writeInt(VaultFormat.FORMAT_VERSION);           // 4 بايت
        dos.writeLong(System.currentTimeMillis());          // 8 بايت
        dos.writeInt(folderCount);                          // 4 بايت
        dos.writeInt(fileCount);                            // 4 بايت
        dos.writeLong(originalTotalSize);                   // 8 بايت
        // الإجمالي حتى الآن: 32 بايت

        byte[] fixed = baos.toByteArray();
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم", e);
        }
        byte[] headerHash = md.digest(fixed);
        dos.write(headerHash); // 32 بايت

        return baos.toByteArray(); // 64 بايت إجمالياً
    }

    private static void writeString(DataOutputStream out, String s) throws IOException {
        byte[] bytes = s.getBytes("UTF-8");
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    /**
     * تقدّم حقيقي بالبايتات: doneBytes من الأصل، totalBytes هو الحجم الأصلي الكامل.
     */
    public interface ProgressListener {
        void onProgress(long doneBytes, long totalBytes, String currentFile);
    }

    public static class VaultStats {
        public int folderCount;
        public int fileCount;
        public long originalTotalSize;
        public long creationTime;
        public long vaultSize; // يُضبط من قبل المتصل بعد الإغلاق
    }
}
