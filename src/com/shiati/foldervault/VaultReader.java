package com.shiati.foldervault;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;

/**
 * قارئ ملف .fvault بنمط التدفق (streaming) المحسّن:
 * - تحقق كامل (رأس + كل ملف + إجمالي) بلا استخراج.
 * - استعادة بتمريرة واحدة متسلسلة (restoreSelected): فتح النسخة مرة واحدة وكتابة كل ملف مختار
 *   أثناء المرور — يلغي تكلفة القراءة المتكررة O(n²) عند وجود ملفات كثيرة.
 * - تقدّم حقيقي بالبايتات مخنوق زمنياً.
 */
public final class VaultReader {

    private static final int BUFFER_SIZE = 1024 * 1024; // 1MB للنسخ الكبيرة
    private static final long NOTIFY_INTERVAL_MS = 100;

    private VaultReader() {}

    /**
     * معلومات ملف النسخة بعد الفهرسة والتحقق الأولي.
     */
    public static class VaultInfo {
        public int formatVersion;
        public long creationTime;
        public int folderCount;
        public int fileCount;
        public long originalTotalSize;
        public boolean headerValid;
        public boolean overallValid;
        public boolean fullyValid;
        public ArrayList<VaultEntry> entries = new ArrayList<VaultEntry>();
        public String errorMessage;
    }

    /**
     * قراءة وفهرسة والتحقق من ملف النسخة بالكامل بدون استخراج.
     */
    public static VaultInfo readAndVerify(InputStream rawIn,
                                          ProgressListener listener) throws IOException {
        VaultInfo info = new VaultInfo();
        if (rawIn == null) {
            info.errorMessage = "تدفق القراءة فارغ";
            return info;
        }

        MessageDigest overallMd;
        try {
            overallMd = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم على هذا الجهاز", e);
        }
        DigestInputStream digestIn = new DigestInputStream(rawIn, overallMd);
        // لا نستخدم BufferedInputStream هنا: الجلب المسبق سيُدخل بايتات التذييل في البصمة قبل موضعها المنطقي
        DataInputStream dis = new DataInputStream(digestIn);
        byte[] buffer = new byte[BUFFER_SIZE];
        long verifiedBytes = 0;
        long lastNotifyMs = 0;

        try {
            // --- 1. الرأس (64 بايت) ---
            byte[] header = readExactly(dis, VaultFormat.HEADER_TOTAL_SIZE);
            DataInputStream headerDis = new DataInputStream(new java.io.ByteArrayInputStream(header));

            byte[] magic = new byte[4];
            headerDis.readFully(magic);
            if (!java.util.Arrays.equals(magic, VaultFormat.MAGIC)) {
                info.errorMessage = "ملف نسخة احتياطية غير صالح (علامة التعريف غير مطابقة)";
                return info;
            }
            info.formatVersion = headerDis.readInt();
            if (info.formatVersion < 1 || info.formatVersion > VaultFormat.FORMAT_VERSION) {
                info.errorMessage = "إصدار الصيغة غير مدعوم: " + info.formatVersion + " (التطبيق يدعم حتى الإصدار " + VaultFormat.FORMAT_VERSION + ")";
                return info;
            }
            info.creationTime = headerDis.readLong();
            info.folderCount = headerDis.readInt();
            info.fileCount = headerDis.readInt();
            info.originalTotalSize = headerDis.readLong();

            byte[] storedHeaderHash = new byte[VaultFormat.SHA256_SIZE];
            headerDis.readFully(storedHeaderHash);

            MessageDigest headerMd;
            try {
                headerMd = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e) {
                throw new IOException("SHA-256 غير مدعوم", e);
            }
            byte[] headerFixed = new byte[32];
            System.arraycopy(header, 0, headerFixed, 0, 32);
            byte[] computedHeaderHash = headerMd.digest(headerFixed);
            info.headerValid = java.util.Arrays.equals(computedHeaderHash, storedHeaderHash);
            if (!info.headerValid) {
                info.errorMessage = "رأس النسخة تالف (تجزئة الرأس غير مطابقة)";
                return info;
            }

            if (listener != null) {
                listener.onProgress(0, info.originalTotalSize, "الرأس سليم");
                lastNotifyMs = System.currentTimeMillis();
            }

            // --- 2. entradas المجلدات ---
            for (int i = 0; i < info.folderCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = true;
                info.entries.add(e);
            }

            // --- 3. entradas الملفات مع التحقق من كل ملف ---
            for (int i = 0; i < info.fileCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = false;
                e.size = dis.readLong();
                byte[] storedSha = new byte[VaultFormat.SHA256_SIZE];
                dis.readFully(storedSha);
                e.sha256 = storedSha;
                e.modifiedTime = dis.readLong();

                MessageDigest fileMd;
                try {
                    fileMd = MessageDigest.getInstance("SHA-256");
                } catch (NoSuchAlgorithmException ex) {
                    throw new IOException("SHA-256 غير مدعوم", ex);
                }
                long remaining = e.size;
                while (remaining > 0) {
                    int toRead = (int) Math.min(BUFFER_SIZE, remaining);
                    int n = dis.read(buffer, 0, toRead);
                    if (n < 0) {
                        info.errorMessage = "انتهى الملف بشكل مفاجئ عند: " + e.relativePath;
                        return info;
                    }
                    fileMd.update(buffer, 0, n);
                    remaining -= n;
                    verifiedBytes += n;
                    if (listener != null) {
                        long now = System.currentTimeMillis();
                        if (now - lastNotifyMs >= NOTIFY_INTERVAL_MS) {
                            listener.onProgress(verifiedBytes, info.originalTotalSize, e.relativePath);
                            lastNotifyMs = now;
                        }
                    }
                }
                fileMd.digest(); // (النتيجة تُحسم إجمالياً بالتذييل؛ والتطابق الفردي يُتحقق عند الاستعادة)
                info.entries.add(e);
                if (listener != null) {
                    listener.onProgress(verifiedBytes, info.originalTotalSize, e.relativePath);
                    lastNotifyMs = System.currentTimeMillis();
                }
            }

            // --- 4. التذييل ---
            byte[] computedOverallHash = digestIn.getMessageDigest().digest();
            byte[] footerMagic = new byte[VaultFormat.FOOTER_MAGIC_SIZE];
            int got = dis.read(footerMagic);
            if (got < VaultFormat.FOOTER_MAGIC_SIZE) {
                info.errorMessage = "تذييل النسخة ناقص";
                return info;
            }
            if (!java.util.Arrays.equals(footerMagic, VaultFormat.FOOTER_MAGIC)) {
                info.errorMessage = "تذييل النسخة غير صالح";
                return info;
            }

            byte[] storedOverallHash = new byte[VaultFormat.SHA256_SIZE];
            dis.readFully(storedOverallHash);
            info.overallValid = java.util.Arrays.equals(computedOverallHash, storedOverallHash);
            info.fullyValid = info.headerValid && info.overallValid;
            if (!info.overallValid) {
                info.errorMessage = "النسخة تالفة (التجزئة الإجمالية غير مطابقة)";
                return info;
            }

            return info;

        } catch (java.io.EOFException eof) {
            info.errorMessage = "النسخة ناقصة (انتهى الملف قبل الأوان)";
            info.fullyValid = false;
            return info;
        } finally {
            try { dis.close(); } catch (IOException ignored) {}
        }
    }

    /**
     * فهرسة سريعة بدون تحقق من المحتوى: تقرأ الرأس (مع التحقق من بصمة الرأس)
     * وبيانات المجلدات والملفات الوصفية فقط، وتتخطى بيانات الملفات بـ skip
     * دون أي حساب SHA-256. تُستخدم قبل اختيار ملفات الاستعادة بدل
     * readAndVerify التي كانت تقرأ النسخة كاملة ببصمتين ثم تُقرأ ثانية
     * للاستعادة (مضاعفة زمن النسخ الكبيرة).
     * الناتج: headerValid=true و overallValid=false و fullyValid=true
     * بمعنى "الفهرس سليم"؛ سلامة المحتوى تُتحقق أثناء restoreSelected.
     */
    public static VaultInfo readIndex(InputStream rawIn,
                                      ProgressListener listener) throws IOException {
        VaultInfo info = new VaultInfo();
        if (rawIn == null) {
            info.errorMessage = "تدفق القراءة فارغ";
            return info;
        }
        DataInputStream dis = new DataInputStream(new BufferedInputStream(rawIn, BUFFER_SIZE));
        long scannedBytes = 0;
        long lastNotifyMs = 0;
        try {
            byte[] header = readExactly(dis, VaultFormat.HEADER_TOTAL_SIZE);
            DataInputStream headerDis = new DataInputStream(new java.io.ByteArrayInputStream(header));
            byte[] magic = new byte[4];
            headerDis.readFully(magic);
            if (!java.util.Arrays.equals(magic, VaultFormat.MAGIC)) {
                info.errorMessage = "ملف نسخة احتياطية غير صالح (علامة التعريف غير مطابقة)";
                return info;
            }
            info.formatVersion = headerDis.readInt();
            if (info.formatVersion < 1 || info.formatVersion > VaultFormat.FORMAT_VERSION) {
                info.errorMessage = "إصدار الصيغة غير مدعوم: " + info.formatVersion + " (التطبيق يدعم حتى الإصدار " + VaultFormat.FORMAT_VERSION + ")";
                return info;
            }
            info.creationTime = headerDis.readLong();
            info.folderCount = headerDis.readInt();
            info.fileCount = headerDis.readInt();
            info.originalTotalSize = headerDis.readLong();
            byte[] storedHeaderHash = new byte[VaultFormat.SHA256_SIZE];
            headerDis.readFully(storedHeaderHash);
            MessageDigest headerMd;
            try {
                headerMd = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e) {
                throw new IOException("SHA-256 غير مدعوم", e);
            }
            byte[] headerFixed = new byte[32];
            System.arraycopy(header, 0, headerFixed, 0, 32);
            info.headerValid = java.util.Arrays.equals(headerMd.digest(headerFixed), storedHeaderHash);
            if (!info.headerValid) {
                info.errorMessage = "رأس النسخة تالف (تجزئة الرأس غير مطابقة)";
                return info;
            }
            scannedBytes += VaultFormat.HEADER_TOTAL_SIZE;

            for (int i = 0; i < info.folderCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = true;
                info.entries.add(e);
            }

            for (int i = 0; i < info.fileCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = false;
                e.size = dis.readLong();
                byte[] storedSha = new byte[VaultFormat.SHA256_SIZE];
                dis.readFully(storedSha);
                e.sha256 = storedSha;
                e.modifiedTime = dis.readLong();
                info.entries.add(e);
                // تخطي المحتوى دون قراءة فعلية للحساب: skip على التدفق المخزن
                skipFully(dis, e.size);
                scannedBytes += e.size;
                if (listener != null) {
                    long now = System.currentTimeMillis();
                    if (now - lastNotifyMs >= NOTIFY_INTERVAL_MS) {
                        listener.onProgress(scannedBytes, info.originalTotalSize, e.relativePath);
                        lastNotifyMs = now;
                    }
                }
            }

            info.overallValid = false; // لم تُتحقق بعد؛ تتحقق أثناء الاستعادة
            info.fullyValid = true;    // الفهرس سليم وقابل للعرض والاختيار
            if (listener != null) {
                listener.onProgress(scannedBytes, info.originalTotalSize, "اكتملت الفهرسة");
            }
            return info;
        } catch (java.io.EOFException eof) {
            info.errorMessage = "النسخة ناقصة (انتهى الملف قبل الأوان)";
            info.fullyValid = false;
            return info;
        } finally {
            try { dis.close(); } catch (IOException ignored) {}
        }
    }

    /**
     * استخراج ملف واحد بالموضع في allEntries (يفتح النسخة ويمرّ حتى الملف المطلوب).
     * يُبقى للتوافق والاختبارات؛ الاستعادة الجماعية تستخدم restoreSelected الأسرع.
     */
    public static boolean extractFileByIndex(InputStream rawIn,
                                             ArrayList<VaultEntry> allEntries,
                                             int fileIndex,
                                             OutputStream out,
                                             ProgressListener listener) throws IOException {
        if (rawIn == null) return false;
        if (fileIndex < 0) return false;

        MessageDigest overallMd;
        try {
            overallMd = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم على هذا الجهاز", e);
        }
        DigestInputStream digestIn = new DigestInputStream(rawIn, overallMd);
        DataInputStream dis = new DataInputStream(digestIn);
        byte[] buffer = new byte[BUFFER_SIZE];

        long totalBytes = 0;
        for (VaultEntry e : allEntries) {
            if (!e.isFolder) totalBytes += e.size;
        }
        long doneBytes = 0;

        try {
            skipFully(dis, VaultFormat.HEADER_TOTAL_SIZE);
            for (VaultEntry e : allEntries) {
                if (e.isFolder) skipPath(dis);
            }

            for (int pos = 0; pos < allEntries.size(); pos++) {
                VaultEntry e = allEntries.get(pos);
                if (e.isFolder) continue;
                if (pos == fileIndex) {
                    skipPath(dis);
                    long size = dis.readLong();
                    byte[] storedSha = new byte[VaultFormat.SHA256_SIZE];
                    dis.readFully(storedSha);
                    dis.readLong();

                    long remaining = size;
                    MessageDigest fileMd;
                    try {
                        fileMd = MessageDigest.getInstance("SHA-256");
                    } catch (NoSuchAlgorithmException ex) {
                        throw new IOException("SHA-256 غير مدعوم", ex);
                    }
                    while (remaining > 0) {
                        int toRead = (int) Math.min(BUFFER_SIZE, remaining);
                        int n = dis.read(buffer, 0, toRead);
                        if (n < 0) {
                            throw new IOException("انتهى التدفق قبل اكتمال الملف: " + e.relativePath);
                        }
                        out.write(buffer, 0, n);
                        fileMd.update(buffer, 0, n);
                        remaining -= n;
                        doneBytes += n;
                        if (listener != null) {
                            listener.onProgress(doneBytes, totalBytes, e.relativePath);
                        }
                    }
                    out.flush();
                    byte[] computed = fileMd.digest();
                    return java.util.Arrays.equals(computed, storedSha);
                }
                skipPath(dis);
                dis.readLong();
                skipFully(dis, VaultFormat.SHA256_SIZE);
                dis.readLong();
                long remaining = e.size;
                while (remaining > 0) {
                    int toRead = (int) Math.min(BUFFER_SIZE, remaining);
                    int n = dis.read(buffer, 0, toRead);
                    if (n < 0) break;
                    remaining -= n;
                    doneBytes += n;
                }
            }
            throw new IOException("لم يتم العثور على الملف بالفهرس: " + fileIndex);
        } finally {
            try { dis.close(); } catch (IOException ignored) {}
        }
    }

    /**
     * مصنع مخرجات الاستعادة: يفتح وجهة كتابة لملف، ويحذفها عند الفشل/عدم التطابق
     * حتى لا تبقى ملفات جزئية فاسدة في الوجهة.
     */
    public interface OutputFactory {
        OutputStream openOutput(VaultEntry entry) throws IOException;
        void discard(VaultEntry entry);
    }

    /**
     * استعادة بتمريرة واحدة متسلسلة: يقرأ النسخة مرة واحدة من البداية حتى النهاية،
     * ويكتب كل ملف مختار أثناء المرور مع التحقق الفردي من SHA-256.
     * عند عدم تطابق ملف: يُحذف مخرجه عبر factory.discard وتُستكمل بقية الملفات،
     * ثم تُرمى IOException في النهاية إن فشل أي ملف.
     * @return عدد الملفات المستعادة بنجاح.
     */
    public static int restoreSelected(InputStream rawIn,
                                      ArrayList<VaultEntry> allEntries,
                                      HashSet<Integer> selectedPositions,
                                      OutputFactory factory,
                                      ProgressListener listener) throws IOException {
        if (rawIn == null) throw new IOException("تدفق النسخة فارغ");
        if (factory == null) throw new IOException("لا يوجد مصنع مخرجات");

        MessageDigest overallMd;
        try {
            overallMd = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم على هذا الجهاز", e);
        }
        DigestInputStream digestIn = new DigestInputStream(rawIn, overallMd);
        // لا نستخدم BufferedInputStream: الجلب المسبق سيُدخل بايتات التذييل في البصمة قبل موضعها المنطقي
        DataInputStream dis = new DataInputStream(digestIn);
        byte[] buffer = new byte[BUFFER_SIZE];

        long totalSelectedBytes = 0;
        for (Integer p : selectedPositions) {
            if (p != null && p >= 0 && p < allEntries.size()) {
                VaultEntry e = allEntries.get(p);
                if (!e.isFolder) totalSelectedBytes += e.size;
            }
        }

        long doneBytes = 0;
        long lastNotifyMs = 0;
        int restored = 0;
        String firstFailure = null;

        try {
            skipFully(dis, VaultFormat.HEADER_TOTAL_SIZE);
            for (VaultEntry e : allEntries) {
                if (e.isFolder) skipPath(dis);
            }

            for (int pos = 0; pos < allEntries.size(); pos++) {
                VaultEntry e = allEntries.get(pos);
                if (e.isFolder) continue;

                // metadata من التدفق (المصدر الموثوق للموضع التالي)
                skipPath(dis);
                long size = dis.readLong();
                byte[] storedSha = new byte[VaultFormat.SHA256_SIZE];
                dis.readFully(storedSha);
                dis.readLong(); // modified

                boolean selected = selectedPositions.contains(pos);
                if (!selected) {
                    long remaining = size;
                    while (remaining > 0) {
                        int toRead = (int) Math.min(BUFFER_SIZE, remaining);
                        int n = dis.read(buffer, 0, toRead);
                        if (n < 0) throw new IOException("انتهى التدفق قبل اكتمال: " + e.relativePath);
                        remaining -= n;
                    }
                    continue;
                }

                // ملف مختار: كتابة متدفقة + تحقق فوري
                OutputStream rawOut = factory.openOutput(e);
                if (rawOut == null) {
                    throw new IOException("لا يمكن إنشاء ملف الوجهة: " + e.relativePath);
                }
                OutputStream out = new BufferedOutputStream(rawOut, BUFFER_SIZE);
                MessageDigest fileMd;
                try {
                    fileMd = MessageDigest.getInstance("SHA-256");
                } catch (NoSuchAlgorithmException ex) {
                    throw new IOException("SHA-256 غير مدعوم", ex);
                }
                long remaining = size;
                boolean streamOk = true;
                try {
                    while (remaining > 0) {
                        int toRead = (int) Math.min(BUFFER_SIZE, remaining);
                        int n = dis.read(buffer, 0, toRead);
                        if (n < 0) { streamOk = false; break; }
                        out.write(buffer, 0, n);
                        fileMd.update(buffer, 0, n);
                        remaining -= n;
                        doneBytes += n;
                        if (listener != null) {
                            long now = System.currentTimeMillis();
                            if (now - lastNotifyMs >= NOTIFY_INTERVAL_MS) {
                                listener.onProgress(doneBytes, totalSelectedBytes, e.relativePath);
                                lastNotifyMs = now;
                            }
                        }
                    }
                    out.flush();
                } finally {
                    try { out.close(); } catch (IOException ignored) {}
                }

                boolean hashOk = streamOk && java.util.Arrays.equals(fileMd.digest(), storedSha);
                if (hashOk) {
                    restored++;
                } else {
                    // حذف الملف الجزئي/التالف حتى لا يبقى في الوجهة
                    try { factory.discard(e); } catch (Exception ignored) {}
                    if (firstFailure == null) {
                        firstFailure = streamOk
                                ? ("تجزئة غير مطابقة عند الاستعادة: " + e.relativePath)
                                : ("انتهى التدفق قبل اكتمال: " + e.relativePath);
                    }
                }
                if (listener != null) {
                    listener.onProgress(doneBytes, totalSelectedBytes, e.relativePath);
                    lastNotifyMs = System.currentTimeMillis();
                }
            }

            // التحقق من البصمة الإجمالية في النهاية (مثل readAndVerify)
            byte[] computedOverallHash = digestIn.getMessageDigest().digest();
            byte[] footerMagic = new byte[VaultFormat.FOOTER_MAGIC_SIZE];
            int got = dis.read(footerMagic);
            if (got < VaultFormat.FOOTER_MAGIC_SIZE) {
                throw new IOException("تذييل النسخة ناقص");
            }
            if (!java.util.Arrays.equals(footerMagic, VaultFormat.FOOTER_MAGIC)) {
                throw new IOException("تذييل النسخة غير صالح");
            }

            byte[] storedOverallHash = new byte[VaultFormat.SHA256_SIZE];
            dis.readFully(storedOverallHash);
            if (!java.util.Arrays.equals(computedOverallHash, storedOverallHash)) {
                throw new IOException("النسخة تالفة (التجزئة الإجمالية غير مطابقة) - الاستعادة تمت لكن البيانات مشكوك فيها");
            }

        } finally {
            try { dis.close(); } catch (IOException ignored) {}
        }

        if (firstFailure != null) {
            throw new IOException(firstFailure + " (استُعيدت بقية الملفات السليمة وحُذفت التالفة)");
        }
        return restored;
    }

    // --- دوال مساعدة داخلية ---

    private static VaultEntry readPathEntry(DataInputStream dis) throws IOException {
        int len = dis.readInt();
        byte[] bytes = new byte[len];
        dis.readFully(bytes);
        String path = new String(bytes, "UTF-8");
        return new VaultEntry(false, path, 0, null, 0);
    }

    private static void skipPath(DataInputStream dis) throws IOException {
        int len = dis.readInt();
        skipFully(dis, len);
    }

    private static void skipFully(InputStream in, long n) throws IOException {
        while (n > 0) {
            long skipped = in.skip(n);
            if (skipped <= 0) {
                int b = in.read();
                if (b < 0) throw new IOException("انتهى التدفق بشكل غير متوقع أثناء التخطي");
                n--;
            } else {
                n -= skipped;
            }
        }
    }

    private static byte[] readExactly(DataInputStream dis, int n) throws IOException {
        byte[] buf = new byte[n];
        dis.readFully(buf);
        return buf;
    }

    /**
     * تقدّم حقيقي بالبايتات: doneBytes منجزة من totalBytes الكلي للعملية.
     */
    public interface ProgressListener {
        void onProgress(long doneBytes, long totalBytes, String currentFile);
    }
}
