package com.shiati.foldervault;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashSet;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

/**
 * قارئ ملف .fvault لكل الصيغ (v1 الأصلية، v2 العادية، v3 المشفرة AES-256-GCM):
 * - تحقق كامل (رأس + ملفات + فهرس ختامي/بصمة إجمالية) بلا استخراج.
 * - فهرسة سريعة readIndex: بيانات وصفية فقط مع تخطي المحتوى دون بصمة.
 * - استعادة restoreSelected بتمريرة واحدة مع تحقق فردي لكل ملف؛
 *   وفي v1 تُتحقق البصمة الإجمالية أيضاً عبر تيار "البصمة على الاستهلاك"
 *   (لا جلب مسبق، والبايتات المتخطاة تُحسب بقراءتها فعلياً).
 * - في v3 تُفك كل ملف بـ AES-256-GCM (تحقق الوسم) وتُقارن بصمة النص الأصلي
 *   مع الفهرس الختامي؛ كلمة المرور مطلوبة لهذه الصيغة فقط.
 */
public final class VaultReader {

    private static final int BUFFER_SIZE = 4 * 1024 * 1024; // 4MB للنسخ الكبيرة
    private static final long NOTIFY_INTERVAL_MS = 100;

    private VaultReader() {}

    /**
     * تيار يجمع: تخزين داخلي كبير من جهة، وبصمة SHA-256 تُحدَّث فقط
     * بالبايتات التي يستهلكها القارئ فعلاً (read/skip) — لا بالبايتات
     * المج prefixed داخل المخزن. هكذا تكون البصمة الإجمالية مطابقة
     * لموضع القراءة المنطقي (قبل التذييل) دون التضحية بالتخزين المؤقت.
     */
    private static final class DigestOnConsumeInputStream extends FilterInputStream {
        private final MessageDigest md;
        private final byte[] buf = new byte[BUFFER_SIZE];
        private int pos = 0;
        private int limit = 0;
        private boolean enabled = true;

        DigestOnConsumeInputStream(InputStream in, MessageDigest md) {
            super(in);
            this.md = md;
        }

        private boolean fill() throws IOException {
            if (pos < limit) return true;
            int n = super.read(buf, 0, buf.length);
            if (n < 0) { pos = 0; limit = 0; return false; }
            pos = 0;
            limit = n;
            return true;
        }

        @Override
        public int read() throws IOException {
            if (!fill()) return -1;
            int b = buf[pos++] & 0xff;
            if (enabled) md.update((byte) b);
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            int total = 0;
            while (total < len) {
                if (!fill()) break;
                int take = Math.min(limit - pos, len - total);
                System.arraycopy(buf, pos, b, off + total, take);
                if (enabled) md.update(b, off + total, take);
                pos += take;
                total += take;
            }
            return total == 0 ? -1 : total;
        }

        @Override
        public long skip(long n) throws IOException {
            long skipped = 0;
            while (skipped < n) {
                if (!fill()) break;
                int take = (int) Math.min(limit - pos, n - skipped);
                if (enabled) md.update(buf, pos, take);
                pos += take;
                skipped += take;
            }
            return skipped;
        }

        @Override
        public int available() throws IOException {
            return (limit - pos) + super.available();
        }

        void setDigestEnabled(boolean enabled) { this.enabled = enabled; }

        byte[] snapshotDigest() {
            try {
                return ((MessageDigest) md.clone()).digest();
            } catch (CloneNotSupportedException e) {
                return md.digest();
            }
        }
    }

    /** معلومات ملف النسخة بعد الفهرسة والتحقق الأولي. */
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

    // ---------- قراءة الترويسة والكتل اللاحقة (مشترك بين كل المسارات) ----------

    private static final class HeaderPeek {
        byte[] header;          // 64 بايت
        int version;
        long creationTime;
        int folderCount;
        int fileCount;
        long totalSize;
        byte[] extBlockRaw;     // يشمل حقل الطول نفسه (v2/v3)
        byte[] cryptoBlock;     // v3 فقط: ملح+تكرارات (20 بايت)
        byte[] salt;
        int kdfIterations;
    }

    private static HeaderPeek readHeaderPeek(DataInputStream dis) throws IOException {
        HeaderPeek h = new HeaderPeek();
        h.header = readExactly(dis, VaultFormat.HEADER_TOTAL_SIZE);
        for (int i = 0; i < VaultFormat.MAGIC.length; i++) {
            if (h.header[i] != VaultFormat.MAGIC[i]) {
                throw new IOException("ملف نسخة احتياطية غير صالح (علامة التعريف غير مطابقة)");
            }
        }
        ByteBuffer bb = ByteBuffer.wrap(h.header);
        h.version = bb.getInt(4);
        if (h.version < 1 || h.version > VaultFormat.FORMAT_VERSION_3) {
            throw new IOException("إصدار الصيغة غير مدعوم: " + h.version);
        }
        h.creationTime = bb.getLong(8);
        h.folderCount = bb.getInt(16);
        h.fileCount = bb.getInt(20);
        h.totalSize = bb.getLong(24);
        byte[] storedHeaderHash = new byte[VaultFormat.SHA256_SIZE];
        System.arraycopy(h.header, 32, storedHeaderHash, 0, VaultFormat.SHA256_SIZE);
        MessageDigest headerMd;
        try {
            headerMd = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم", e);
        }
        byte[] headerFixed = new byte[VaultFormat.HEADER_FIXED_SIZE];
        System.arraycopy(h.header, 0, headerFixed, 0, VaultFormat.HEADER_FIXED_SIZE);
        if (!java.util.Arrays.equals(headerMd.digest(headerFixed), storedHeaderHash)) {
            throw new IOException("رأس النسخة تالف (تجزئة الرأس غير مطابقة)");
        }
        if (h.version >= VaultFormat.FORMAT_VERSION_2) {
            int extLen = dis.readInt();
            if (extLen < 4 || extLen > 4096) {
                throw new IOException("كتلة امتداد النسخة غير صالحة");
            }
            byte[] payload = readExactly(dis, extLen - 4);
            h.extBlockRaw = new byte[4 + payload.length];
            System.arraycopy(ByteBuffer.allocate(4).putInt(extLen).array(), 0, h.extBlockRaw, 0, 4);
            System.arraycopy(payload, 0, h.extBlockRaw, 4, payload.length);
        }
        if (h.version == VaultFormat.FORMAT_VERSION_3) {
            h.cryptoBlock = readExactly(dis, VaultFormat.CRYPTO_BLOCK_SIZE);
            h.salt = new byte[VaultFormat.SALT_SIZE];
            System.arraycopy(h.cryptoBlock, 0, h.salt, 0, VaultFormat.SALT_SIZE);
            h.kdfIterations = ByteBuffer.wrap(h.cryptoBlock, VaultFormat.SALT_SIZE, 4).getInt();
            if (h.kdfIterations <= 0) {
                throw new IOException("معامل اشتقاق المفتاح في النسخة غير صالح");
            }
        }
        return h;
    }

    private static SecretKey deriveKey(HeaderPeek h, char[] password) throws IOException {
        if (password == null || password.length == 0) {
            throw new IOException("هذه النسخة الاحتياطية مشفرة (AES-256-GCM) وتحتاج كلمة المرور");
        }
        return VaultWriter.deriveKey(password, h.salt, h.kdfIterations);
    }

    private static byte[] footerShaOf(ArrayList<byte[]> shas, int index) {
        return (index >= 0 && index < shas.size()) ? shas.get(index) : null;
    }

    /** قراءة فهرس v2/v3 الختامي والتحقق من بصمته. يعيد قائمة البصمات أو يرمي. */
    private static ArrayList<byte[]> readFooterIndex(DataInputStream dis, int fileCount) throws IOException {
        ArrayList<byte[]> shas = new ArrayList<byte[]>(fileCount);
        MessageDigest idxMd;
        try {
            idxMd = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم", e);
        }
        for (int i = 0; i < fileCount; i++) {
            byte[] s = readExactly(dis, VaultFormat.SHA256_SIZE);
            shas.add(s);
            idxMd.update(s);
        }
        byte[] storedIndexHash = readExactly(dis, VaultFormat.SHA256_SIZE);
        if (!java.util.Arrays.equals(idxMd.digest(), storedIndexHash)) {
            throw new IOException("فهرس النسخة الختامي تالف (بصمة الفهرس غير مطابقة)");
        }
        byte[] magic = readExactly(dis, VaultFormat.FOOTER_MAGIC_SIZE);
        if (!java.util.Arrays.equals(magic, VaultFormat.FOOTER_MAGIC)) {
            throw new IOException("تذييل النسخة غير صالح");
        }
        return shas;
    }

    /**
     * فك مقاطع ملف v3 واحداً تلو الآخر (1MB لكل مقطع) مع التحقق من وسم كل مقطع.
     * عند فشل وسم مقطع يستمر استهلاك بقية المقاطع لمحاذاة التدفق.
     * @return 0 نجاح كامل، 1 فشل وسم (كلمة مرور خاطئة/تلف)، 2 انتهاء التدفق قبل الاكتمال
     */
    private static int decryptSegments(DataInputStream dis, SecretKey key, byte[] baseNonce,
                                       byte[] aadBase, long plainSize, MessageDigest fileMd,
                                       OutputStream out, ProgressListener listener,
                                       long[] doneCounter, long totalBytes, String currentFile)
            throws IOException {
        byte[] ctBuf = new byte[VaultFormat.GCM_SEGMENT_SIZE + 16];
        long plainRemaining = plainSize;
        int seg = 0;
        long lastNotify = System.currentTimeMillis();
        int segments = plainSize == 0 ? 1 : 0;
        while (plainSize == 0 ? seg < segments : plainRemaining > 0) {
            int want = plainSize == 0 ? 0 : (int) Math.min(VaultFormat.GCM_SEGMENT_SIZE, plainRemaining);
            int ctLen = want + 16;
            int got = 0;
            while (got < ctLen) {
                int n = dis.read(ctBuf, got, ctLen - got);
                if (n < 0) break;
                got += n;
            }
            if (got < ctLen) return 2;
            try {
                Cipher cipher = VaultWriter.newCipher(Cipher.DECRYPT_MODE, key,
                        VaultWriter.segmentNonce(baseNonce, seg),
                        VaultWriter.segmentAad(aadBase, seg));
                byte[] pt = cipher.doFinal(ctBuf, 0, ctLen);
                if (pt != null && pt.length > 0) {
                    if (fileMd != null) fileMd.update(pt);
                    if (out != null) out.write(pt);
                }
            } catch (Exception ex) {
                // وسم غير صالح: استهلك بقية المقاطع لمحاذاة التدفق ثم أبلغ
                plainRemaining -= want;
                seg++;
                if (doneCounter != null) doneCounter[0] += ctLen;
                while (plainRemaining > 0) {
                    int w2 = (int) Math.min(VaultFormat.GCM_SEGMENT_SIZE, plainRemaining);
                    int need = w2 + 16;
                    int g2 = 0;
                    while (g2 < need) { int n = dis.read(ctBuf, g2, need - g2); if (n < 0) break; g2 += n; }
                    if (g2 < need) return 2;
                    plainRemaining -= w2;
                    seg++;
                    if (doneCounter != null) doneCounter[0] += need;
                }
                return 1;
            }
            plainRemaining -= want;
            seg++;
            if (doneCounter != null) doneCounter[0] += ctLen;
            if (listener != null && doneCounter != null) {
                long now = System.currentTimeMillis();
                if (now - lastNotify >= NOTIFY_INTERVAL_MS) {
                    listener.onProgress(doneCounter[0], totalBytes, currentFile);
                    lastNotify = now;
                }
            }
        }
        return 0;
    }
    // ---------- التحقق الكامل ----------

    public static VaultInfo readAndVerify(InputStream rawIn,
                                          ProgressListener listener) throws IOException {
        return readAndVerify(rawIn, listener, null);
    }

    /**
     * قراءة وفهرسة وتحقق كامل بدون استخراج:
     * v1: بصمة إجمالية واحدة أثناء القراءة (دون بصمة فردية مهدرة).
     * v2: بصمة فردية لكل ملف تُقارن بالفهرس الختامي.
     * v3: فك AES-GCM لكل ملف (تحقق الوسم) + مقارنة بصمة النص الأصلي بالفهرس.
     */
    public static VaultInfo readAndVerify(InputStream rawIn,
                                          ProgressListener listener,
                                          char[] password) throws IOException {
        VaultInfo info = new VaultInfo();
        if (rawIn == null) {
            info.errorMessage = "تدفق القراءة فارغ";
            return info;
        }
        BufferedInputStream bis = new BufferedInputStream(rawIn, BUFFER_SIZE);
        DataInputStream plain = new DataInputStream(bis);
        HeaderPeek h;
        try {
            h = readHeaderPeek(plain);
        } catch (IOException e) {
            info.errorMessage = e.getMessage();
            return info;
        }
        info.formatVersion = h.version;
        info.creationTime = h.creationTime;
        info.folderCount = h.folderCount;
        info.fileCount = h.fileCount;
        info.originalTotalSize = h.totalSize;
        info.headerValid = true;

        boolean isV1 = h.version == 1;
        boolean isV3 = h.version == VaultFormat.FORMAT_VERSION_3;
        MessageDigest overallMd = null;
        DigestOnConsumeInputStream digestIn = null;
        DataInputStream dis;
        if (isV1) {
            try {
                overallMd = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e) {
                throw new IOException("SHA-256 غير مدعوم على هذا الجهاز", e);
            }
            overallMd.update(h.header);
            digestIn = new DigestOnConsumeInputStream(bis, overallMd);
            dis = new DataInputStream(digestIn);
        } else {
            dis = plain;
        }

        SecretKey key = null;
        if (isV3) {
            try {
                key = deriveKey(h, password);
            } catch (IOException e) {
                info.errorMessage = e.getMessage();
                return info;
            }
        }

        byte[] buffer = new byte[Math.min(BUFFER_SIZE, 1024 * 1024)];
        long verifiedBytes = 0;
        long lastNotifyMs = 0;
        try {
            if (listener != null) {
                listener.onProgress(0, info.originalTotalSize, "الرأس سليم");
                lastNotifyMs = System.currentTimeMillis();
            }

            for (int i = 0; i < info.folderCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = true;
                info.entries.add(e);
            }

            String firstMismatch = null;
            ArrayList<byte[]> computedShas = new ArrayList<byte[]>();
            for (int i = 0; i < info.fileCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = false;
                e.size = dis.readLong();
                byte[] storedSha = null;
                if (isV1) {
                    storedSha = readExactly(dis, VaultFormat.SHA256_SIZE);
                    e.sha256 = storedSha;
                }
                e.modifiedTime = dis.readLong();
                long plainSize = e.size;
                byte[] nonce = null;
                if (isV3) nonce = readExactly(dis, VaultFormat.GCM_NONCE_SIZE);

                MessageDigest fileMd = null;
                if (!isV1) {
                    try {
                        fileMd = MessageDigest.getInstance("SHA-256");
                    } catch (NoSuchAlgorithmException ex) {
                        throw new IOException("SHA-256 غير مدعوم", ex);
                    }
                }
                if (isV3) {
                    long[] doneHolder = new long[]{verifiedBytes};
                    int segCode = decryptSegments(dis, key, nonce,
                            VaultWriter.buildAad(h.header, h.extBlockRaw, h.cryptoBlock, e.relativePath, i),
                            plainSize, fileMd, null, listener, doneHolder,
                            info.originalTotalSize, e.relativePath);
                    verifiedBytes = doneHolder[0];
                    if (segCode != 0 && firstMismatch == null) firstMismatch = e.relativePath;
                    if (listener != null) {
                        listener.onProgress(verifiedBytes, info.originalTotalSize, e.relativePath);
                        lastNotifyMs = System.currentTimeMillis();
                    }
                } else {
                    long remaining = plainSize;
                    boolean streamOk = true;
                    while (remaining > 0) {
                        int toRead = (int) Math.min(buffer.length, remaining);
                        int n = dis.read(buffer, 0, toRead);
                        if (n < 0) { streamOk = false; break; }
                        remaining -= n;
                        if (!isV1) fileMd.update(buffer, 0, n);
                        verifiedBytes += n;
                        if (listener != null) {
                            long now = System.currentTimeMillis();
                            if (now - lastNotifyMs >= NOTIFY_INTERVAL_MS) {
                                listener.onProgress(verifiedBytes, info.originalTotalSize, e.relativePath);
                                lastNotifyMs = now;
                            }
                        }
                    }
                    if (!streamOk) {
                        info.errorMessage = "انتهى الملف بشكل مفاجئ عند: " + e.relativePath;
                        return info;
                    }
                }
                if (!isV1) {
                    e.sha256 = fileMd.digest();
                    computedShas.add(e.sha256);
                }
                info.entries.add(e);
                if (listener != null) {
                    listener.onProgress(verifiedBytes, info.originalTotalSize, e.relativePath);
                    lastNotifyMs = System.currentTimeMillis();
                }
            }

            if (isV1) {
                byte[] computedOverallHash = digestIn.snapshotDigest();
                digestIn.setDigestEnabled(false);
                byte[] footerMagic = readExactly(dis, VaultFormat.FOOTER_MAGIC_SIZE);
                if (!java.util.Arrays.equals(footerMagic, VaultFormat.FOOTER_MAGIC)) {
                    info.errorMessage = "تذييل النسخة غير صالح";
                    return info;
                }
                byte[] storedOverallHash = readExactly(dis, VaultFormat.SHA256_SIZE);
                info.overallValid = java.util.Arrays.equals(computedOverallHash, storedOverallHash);
                if (!info.overallValid) {
                    info.errorMessage = "النسخة تالفة (التجزئة الإجمالية غير مطابقة)";
                }
            } else {
                ArrayList<byte[]> footerShas;
                try {
                    footerShas = readFooterIndex(dis, info.fileCount);
                } catch (IOException e) {
                    info.errorMessage = e.getMessage();
                    info.overallValid = false;
                    return info;
                }
                info.overallValid = firstMismatch == null;
                if (firstMismatch == null) {
                    for (int i = 0; i < computedShas.size(); i++) {
                        if (!java.util.Arrays.equals(computedShas.get(i), footerShaOf(footerShas, i))) {
                            info.overallValid = false;
                            firstMismatch = info.entries.get(info.folderCount + i).relativePath;
                            break;
                        }
                    }
                }
                if (!info.overallValid) {
                    info.errorMessage = "بصمة ملف غير مطابقة (بيانات تالفة أو كلمة مرور خاطئة): " + firstMismatch;
                }
            }
            info.fullyValid = info.headerValid && info.overallValid;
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
     * دون أي حساب SHA-256. لا تحتاج كلمة مرور حتى للنسخ المشفرة v3.
     * الناتج: headerValid=true و overallValid=false و fullyValid=true
     * بمعنى "الفهرس سليم"؛ سلامة المحتوى تُتحقق أثناء restoreSelected.
     * في v2/v3 تكون بصمة كل إدخال null هنا (تُشتق أثناء الاستعادة/التحقق).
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
            HeaderPeek h = readHeaderPeek(dis);
            boolean isV1 = h.version == 1;
            boolean isV3 = h.version == VaultFormat.FORMAT_VERSION_3;
            info.formatVersion = h.version;
            info.creationTime = h.creationTime;
            info.folderCount = h.folderCount;
            info.fileCount = h.fileCount;
            info.originalTotalSize = h.totalSize;
            info.headerValid = true;
            scannedBytes += VaultFormat.HEADER_TOTAL_SIZE;

            if (listener != null) {
                listener.onProgress(0, info.originalTotalSize, "الرأس سليم");
                lastNotifyMs = System.currentTimeMillis();
            }

            for (int i = 0; i < info.folderCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = true;
                info.entries.add(e);
            }

            for (int i = 0; i < info.fileCount; i++) {
                VaultEntry e = readPathEntry(dis);
                e.isFolder = false;
                e.size = dis.readLong();
                if (isV1) {
                    e.sha256 = readExactly(dis, VaultFormat.SHA256_SIZE);
                }
                e.modifiedTime = dis.readLong();
                if (isV3) skipFully(dis, VaultFormat.GCM_NONCE_SIZE);
                info.entries.add(e);
                skipFully(dis, isV3 ? e.size + 16 : e.size);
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
        } catch (IOException ioe) {
            info.errorMessage = ioe.getMessage();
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
        return extractFileByIndex(rawIn, allEntries, fileIndex, out, listener, null);
    }

    public static boolean extractFileByIndex(InputStream rawIn,
                                             ArrayList<VaultEntry> allEntries,
                                             int fileIndex,
                                             OutputStream out,
                                             ProgressListener listener,
                                             char[] password) throws IOException {
        if (rawIn == null) return false;
        if (fileIndex < 0) return false;

        DataInputStream dis = new DataInputStream(new BufferedInputStream(rawIn, BUFFER_SIZE));
        byte[] buffer = new byte[Math.min(BUFFER_SIZE, 1024 * 1024)];

        long totalBytes = 0;
        for (VaultEntry e : allEntries) {
            if (!e.isFolder) totalBytes += e.size;
        }
        long doneBytes = 0;

        HeaderPeek h;
        try {
            h = readHeaderPeek(dis);
        } catch (IOException e) {
            throw e;
        }
        boolean isV1 = h.version == 1;
        boolean isV3 = h.version == VaultFormat.FORMAT_VERSION_3;
        SecretKey key = null;
        if (isV3) key = deriveKey(h, password);

        try {
            for (VaultEntry e : allEntries) {
                if (e.isFolder) skipPath(dis);
            }

            byte[] computedTargetSha = null;
            int fileOrdinal = -1;
            boolean found = false;
            for (int pos = 0; pos < allEntries.size(); pos++) {
                VaultEntry e = allEntries.get(pos);
                if (e.isFolder) continue;
                fileOrdinal++;
                skipPath(dis);
                long size = dis.readLong();
                byte[] storedSha = null;
                if (isV1) storedSha = readExactly(dis, VaultFormat.SHA256_SIZE);
                dis.readLong(); // modified
                byte[] nonce = null;
                if (isV3) nonce = readExactly(dis, VaultFormat.GCM_NONCE_SIZE);
                long dataBytes = isV3 ? size + 16 : size;

                if (pos == fileIndex) {
                    found = true;
                    MessageDigest fileMd;
                    try {
                        fileMd = MessageDigest.getInstance("SHA-256");
                    } catch (NoSuchAlgorithmException ex) {
                        throw new IOException("SHA-256 غير مدعوم", ex);
                    }
                    if (isV3) {
                        long[] doneHolder = new long[]{doneBytes};
                        int segCode = decryptSegments(dis, key, nonce,
                                VaultWriter.buildAad(h.header, h.extBlockRaw, h.cryptoBlock,
                                        e.relativePath, fileOrdinal),
                                size, fileMd, out, listener, doneHolder, totalBytes, e.relativePath);
                        doneBytes = doneHolder[0];
                        out.flush();
                        if (segCode == 1) return false; // وسم GCM غير صالح
                        if (segCode == 2) {
                            throw new IOException("انتهى التدفق قبل اكتمال الملف: " + e.relativePath);
                        }
                    } else {
                        long remaining = dataBytes;
                        while (remaining > 0) {
                            int toRead = (int) Math.min(buffer.length, remaining);
                            int n = dis.read(buffer, 0, toRead);
                            if (n < 0) {
                                throw new IOException("انتهى التدفق قبل اكتمال الملف: " + e.relativePath);
                            }
                            remaining -= n;
                            doneBytes += n;
                            out.write(buffer, 0, n);
                            fileMd.update(buffer, 0, n);
                            if (listener != null) {
                                listener.onProgress(doneBytes, totalBytes, e.relativePath);
                            }
                        }
                        out.flush();
                    }
                    computedTargetSha = fileMd.digest();
                    if (isV1) {
                        return java.util.Arrays.equals(computedTargetSha, storedSha);
                    }
                    break;
                }
                skipFully(dis, dataBytes);
                doneBytes += size;
            }
            if (!found) {
                throw new IOException("لم يتم العثور على الملف بالفهرس: " + fileIndex);
            }
            // v2/v3: تخطي بقية الملفات ثم مقارنة بصمة الهدف مع الفهرس الختامي
            for (int pos = fileIndex + 1; pos < allEntries.size(); pos++) {
                VaultEntry e = allEntries.get(pos);
                if (e.isFolder) continue;
                skipPath(dis);
                long size = dis.readLong();
                if (isV1) readExactly(dis, VaultFormat.SHA256_SIZE);
                dis.readLong();
                if (isV3) skipFully(dis, VaultFormat.GCM_NONCE_SIZE);
                skipFully(dis, isV3 ? size + 16 : size);
            }
            ArrayList<byte[]> footerShas = readFooterIndex(dis, h.fileCount);
            int targetOrdinal = 0;
            for (int pos = 0; pos < fileIndex; pos++) {
                if (!allEntries.get(pos).isFolder) targetOrdinal++;
            }
            return java.util.Arrays.equals(computedTargetSha, footerShaOf(footerShas, targetOrdinal));
        } finally {
            try { dis.close(); } catch (IOException ignored) {}
        }
    }

    public interface OutputFactory {
        OutputStream openOutput(VaultEntry entry) throws IOException;
        void discard(VaultEntry entry);
    }

    /**
     * استعادة بتمريرة واحدة متسلسلة: يقرأ النسخة مرة واحدة من البداية حتى النهاية،
     * ويكتب كل ملف مختار أثناء المرور مع التحقق الفردي من SHA-256.
     * v1: يتحقق أيضاً من البصمة الإجمالية عبر تيار الاستهلاك (شامل المتخطى).
     * v2/v3: يُتحقق من كل ملف مقابل الفهرس الختامي بعد انتهاء البيانات،
     * وتُحذف الملفات غير المطابقة عبر factory.discard.
     * عند أي فشل ملف تُستكمل بقية الملفات ثم تُرمى IOException في النهاية.
     * @return عدد الملفات المستعادة بنجاح.
     */
    public static int restoreSelected(InputStream rawIn,
                                      ArrayList<VaultEntry> allEntries,
                                      HashSet<Integer> selectedPositions,
                                      OutputFactory factory,
                                      ProgressListener listener) throws IOException {
        return restoreSelected(rawIn, allEntries, selectedPositions, factory, listener, null);
    }

    public static int restoreSelected(InputStream rawIn,
                                      ArrayList<VaultEntry> allEntries,
                                      HashSet<Integer> selectedPositions,
                                      OutputFactory factory,
                                      ProgressListener listener,
                                      char[] password) throws IOException {
        if (rawIn == null) throw new IOException("تدفق النسخة فارغ");
        if (factory == null) throw new IOException("لا يوجد مصنع مخرجات");

        BufferedInputStream bis = new BufferedInputStream(rawIn, BUFFER_SIZE);
        DataInputStream plain = new DataInputStream(bis);
        HeaderPeek h = readHeaderPeek(plain);

        boolean isV1 = h.version == 1;
        boolean isV3 = h.version == VaultFormat.FORMAT_VERSION_3;
        DigestOnConsumeInputStream digestIn = null;
        DataInputStream dis;
        if (isV1) {
            MessageDigest overallMd;
            try {
                overallMd = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e) {
                throw new IOException("SHA-256 غير مدعوم على هذا الجهاز", e);
            }
            overallMd.update(h.header);
            digestIn = new DigestOnConsumeInputStream(bis, overallMd);
            dis = new DataInputStream(digestIn);
        } else {
            dis = plain;
        }
        SecretKey key = null;
        if (isV3) key = deriveKey(h, password);

        byte[] buffer = new byte[Math.min(BUFFER_SIZE, 1024 * 1024)];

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
        int fileOrdinal = -1;
        ArrayList<byte[]> computedShas = new ArrayList<byte[]>();
        ArrayList<VaultEntry> writtenEntries = new ArrayList<VaultEntry>();
        ArrayList<Integer> writtenOrdinals = new ArrayList<Integer>();

        try {
            for (VaultEntry e : allEntries) {
                if (e.isFolder) skipPath(dis);
            }

            for (int pos = 0; pos < allEntries.size(); pos++) {
                VaultEntry e = allEntries.get(pos);
                if (e.isFolder) continue;
                fileOrdinal++;

                // metadata من التدفق (المصدر الموثوق للموضع التالي)
                skipPath(dis);
                long size = dis.readLong();
                byte[] storedSha = null;
                if (isV1) {
                    storedSha = readExactly(dis, VaultFormat.SHA256_SIZE);
                }
                dis.readLong(); // modified
                byte[] nonce = null;
                if (isV3) nonce = readExactly(dis, VaultFormat.GCM_NONCE_SIZE);
                long dataBytes = isV3 ? size + 16 : size;

                boolean selected = selectedPositions.contains(pos);
                if (!selected) {
                    skipFully(dis, dataBytes);
                    computedShas.add(null);
                    continue;
                }

                // ملف مختار: كتابة متدفقة + تحقق فوري (v1) أو مؤجل للفهرس (v2/v3)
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
                boolean streamOk = true;
                boolean tagOk = true;
                try {
                    if (isV3) {
                        long[] doneHolder = new long[]{doneBytes};
                        int segCode = decryptSegments(dis, key, nonce,
                                VaultWriter.buildAad(h.header, h.extBlockRaw, h.cryptoBlock,
                                        e.relativePath, fileOrdinal),
                                size, fileMd, out, listener, doneHolder,
                                totalSelectedBytes, e.relativePath);
                        doneBytes = doneHolder[0];
                        if (segCode == 1) tagOk = false;
                        else if (segCode == 2) streamOk = false;
                    } else {
                        long remaining = dataBytes;
                        while (remaining > 0) {
                            int toRead = (int) Math.min(buffer.length, remaining);
                            int n = dis.read(buffer, 0, toRead);
                            if (n < 0) { streamOk = false; break; }
                            remaining -= n;
                            out.write(buffer, 0, n);
                            fileMd.update(buffer, 0, n);
                            doneBytes += n;
                            if (listener != null) {
                                long now = System.currentTimeMillis();
                                if (now - lastNotifyMs >= NOTIFY_INTERVAL_MS) {
                                    listener.onProgress(doneBytes, totalSelectedBytes, e.relativePath);
                                    lastNotifyMs = now;
                                }
                            }
                        }
                    }
                    out.flush();
                } finally {
                    try { out.close(); } catch (IOException ignored) {}
                }

                byte[] computedSha = fileMd.digest();
                computedShas.add(computedSha);
                boolean hashOk = streamOk && tagOk
                        && (isV1 ? streamOk && java.util.Arrays.equals(computedSha, storedSha) : true);
                if (hashOk) {
                    restored++;
                    writtenEntries.add(e);
                    writtenOrdinals.add(fileOrdinal);
                } else {
                    try { factory.discard(e); } catch (Exception ignored) {}
                    if (firstFailure == null) {
                        firstFailure = !streamOk
                                ? ("انتهى التدفق قبل اكتمال: " + e.relativePath)
                                : (!tagOk
                                    ? ("فشل تحقق تشفير الملف (كلمة مرور خاطئة أو بيانات تالفة): " + e.relativePath)
                                    : ("تجزئة غير مطابقة عند الاستعادة: " + e.relativePath));
                    }
                    if (!streamOk) break;
                }
                if (listener != null) {
                    listener.onProgress(doneBytes, totalSelectedBytes, e.relativePath);
                    lastNotifyMs = System.currentTimeMillis();
                }
            }

            if (isV1) {
                // التحقق من البصمة الإجمالية (تشمل كل ما استُهلك فعلاً)
                byte[] computedOverallHash = digestIn.snapshotDigest();
                digestIn.setDigestEnabled(false);
                byte[] footerMagic = readExactly(dis, VaultFormat.FOOTER_MAGIC_SIZE);
                if (!java.util.Arrays.equals(footerMagic, VaultFormat.FOOTER_MAGIC)) {
                    throw new IOException("تذييل النسخة غير صالح");
                }
                byte[] storedOverallHash = readExactly(dis, VaultFormat.SHA256_SIZE);
                if (!java.util.Arrays.equals(computedOverallHash, storedOverallHash)) {
                    throw new IOException("النسخة تالفة (التجزئة الإجمالية غير مطابقة)");
                }
            } else {
                ArrayList<byte[]> footerShas = readFooterIndex(dis, h.fileCount);
                // مطابقة كل ملف مكتوب مع بصمته في الفهرس بحسب رقمه الترتيبي
                for (int wi = 0; wi < writtenEntries.size(); wi++) {
                    int ord = writtenOrdinals.get(wi);
                    byte[] comp = computedShas.get(ord);
                    VaultEntry we = writtenEntries.get(wi);
                    if (!java.util.Arrays.equals(comp, footerShaOf(footerShas, ord))) {
                        restored--;
                        try { factory.discard(we); } catch (Exception ignored) {}
                        if (firstFailure == null) {
                            firstFailure = "تجزئة غير مطابقة عند الاستعادة: " + we.relativePath;
                        }
                    }
                }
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
        if (len < 0 || len > 64 * 1024 * 1024) {
            throw new IOException("طول مسار غير صالح في النسخة: " + len);
        }
        byte[] bytes = new byte[len];
        dis.readFully(bytes);
        String path = new String(bytes, "UTF-8");
        return new VaultEntry(false, path, 0, null, 0);
    }

    private static void skipPath(DataInputStream dis) throws IOException {
        int len = dis.readInt();
        if (len < 0 || len > 64 * 1024 * 1024) {
            throw new IOException("طول مسار غير صالح في النسخة: " + len);
        }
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
