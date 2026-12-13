package com.shiati.foldervault;

import android.content.ContentResolver;
import android.net.Uri;
import android.provider.OpenableColumns;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * كاتب ملف .fvault بصيغتين جديدتين (v2 عادي / v3 مشفّر AES-256-GCM)،
 * مع إبقاء قراءة v1 في القارئ:
 * - تمريرة واحدة: كل ملف يُقرأ مرة واحدة، وتُحسب بصمة SHA-256 لنصّه
 *   الأصلي أثناء النسخ نفسه (لا قراءة بصمة مسبقة منفصلة)، وتُخزّن البصمات
 *   في فهرس ختامي بعد البيانات.
 * - عند وجود كلمة مرور: كل ملف يُشفّر بـ AES-256-GCM بنون عشوائي مستقل
 *   (12 بايت) وAAD يربط الترويسة+المسار+رقم الملف، والمفتاح مشتق
 *   بـ PBKDF2-HMAC-SHA256 من كلمة المرور وملح عشوائي في الترويسة.
 * - كتلة امتداد (ext) بعد الترويسة بحقول محجوزة (أعلام/رقم جزء/عدد أجزاء)
 *   تسمح مستقبلاً بتقسيم النسخة والاستئناف دون كسر توافق v2/v3.
 * - لا يحمل المحتوى كاملاً في RAM أبداً (تدفق كامل).
 */
public final class VaultWriter {

    private static final int BUFFER_SIZE = 4 * 1024 * 1024; // 4MB للنسخ الكبيرة
    private static final long NOTIFY_INTERVAL_MS = 100; // خنق تحديثات الواجهة
    static final int PBKDF2_ITERATIONS = 600_000;

    private VaultWriter() {}

    /**
     * كتابة نسخة بلا تشفير (v2). التوافق الخلفي: القارئ يقرأ v1 وv2 وv3.
     */
    public static VaultStats writeVault(ContentResolver resolver, OutputStream out,
                                        ArrayList<VaultEntry> entries,
                                        ProgressListener listener) throws IOException {
        return writeVault(resolver, out, entries, listener, null);
    }

    /**
     * كتابة نسخة: إن وُجدت كلمة مرور غير فارغة تُكتب بصيغة v3 المشفرة
     * (AES-256-GCM لكل ملف)، وإلا بصيغة v2 العادية.
     */
    public static VaultStats writeVault(ContentResolver resolver, OutputStream out,
                                        ArrayList<VaultEntry> entries,
                                        ProgressListener listener,
                                        char[] password) throws IOException {
        boolean encrypted = password != null && password.length > 0;
        int version = encrypted ? VaultFormat.FORMAT_VERSION_3 : VaultFormat.FORMAT_VERSION_2;

        // تحديث الأحجام من المصدر قبل الكتابة (دقة الترويسة والبيانات الوصفية)
        int folderCount = 0;
        int fileCount = 0;
        long originalTotalSize = 0;
        for (VaultEntry e : entries) {
            if (e.isFolder) {
                folderCount++;
            } else {
                fileCount++;
                if (e.sourceUri != null) {
                    long refreshed = querySize(resolver, e.sourceUri);
                    if (refreshed >= 0) e.size = refreshed;
                }
                originalTotalSize += e.size;
            }
        }

        DataOutputStream dataOut = new DataOutputStream(new BufferedOutputStream(out, BUFFER_SIZE));
        long doneBytes = 0;
        long lastNotifyMs = 0;

        // 1. الترويسة (64 بايت) + كتلة الامتداد + كتلة التشفير (v3)
        byte[] header = buildHeader(folderCount, fileCount, originalTotalSize, version);
        dataOut.write(header);
        byte[] extBlock = buildExtBlock(encrypted ? 1 : 0);
        dataOut.write(extBlock);
        byte[] salt = null;
        SecretKey key = null;
        byte[] cryptoBlock = null;
        if (encrypted) {
            salt = new byte[VaultFormat.SALT_SIZE];
            new SecureRandom().nextBytes(salt);
            cryptoBlock = ByteBuffer.allocate(VaultFormat.CRYPTO_BLOCK_SIZE)
                    .put(salt).putInt(PBKDF2_ITERATIONS).array();
            dataOut.write(cryptoBlock);
            key = deriveKey(password, salt, PBKDF2_ITERATIONS);
        }
        if (listener != null) {
            listener.onProgress(doneBytes, originalTotalSize, "بدء النسخ...");
            lastNotifyMs = System.currentTimeMillis();
        }

        // 2. المجلدات (بيانات تعريفية بدون محتوى)
        for (VaultEntry e : entries) {
            if (!e.isFolder) continue;
            writeString(dataOut, e.relativePath);
        }

        // 3. الملفات: بيانات وصفية ثم محتوى (مشفر عند v3) مع بصمة أثناء النسخ
        SecureRandom random = encrypted ? new SecureRandom() : null;
        ArrayList<byte[]> footerShas = new ArrayList<byte[]>(fileCount);
        MessageDigest indexMd;
        try {
            indexMd = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم على هذا الجهاز", e);
        }
        byte[] buffer = new byte[BUFFER_SIZE];
        int fileIndex = 0;
        for (VaultEntry e : entries) {
            if (e.isFolder) continue;

            // metadata: path_length + path + size + modified_time (+ nonce عند التشفير)
            writeString(dataOut, e.relativePath);
            dataOut.writeLong(e.size);
            dataOut.writeLong(e.modifiedTime);
            byte[] nonce = null;
            byte[] aadBase = null;
            if (encrypted) {
                nonce = new byte[VaultFormat.GCM_NONCE_SIZE];
                random.nextBytes(nonce);
                dataOut.write(nonce);
                aadBase = buildAad(header, extBlock, cryptoBlock, e.relativePath, fileIndex);
            }

            if (e.sourceUri == null) {
                throw new IOException("لا يوجد sourceUri للملف: " + e.relativePath);
            }
            MessageDigest fileMd;
            try {
                fileMd = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException ex) {
                throw new IOException("SHA-256 غير مدعوم", ex);
            }
            InputStream in = null;
            try {
                InputStream rawIn = resolver.openInputStream(e.sourceUri);
                if (rawIn == null) {
                    throw new IOException("لا يمكن فتح تدفق القراءة للملف: " + e.relativePath);
                }
                in = new BufferedInputStream(rawIn, BUFFER_SIZE);
                long remaining = e.size;
                int segIndex = 0;
                if (encrypted && e.size == 0) {
                    Cipher c0 = newCipher(Cipher.ENCRYPT_MODE, key,
                            segmentNonce(nonce, 0), segmentAad(aadBase, 0));
                    dataOut.write(c0.doFinal(new byte[0]));
                }
                while (remaining > 0) {
                    if (encrypted) {
                        int want = (int) Math.min(VaultFormat.GCM_SEGMENT_SIZE, remaining);
                        int got = 0;
                        while (got < want) {
                            int n = in.read(buffer, got, want - got);
                            if (n < 0) break;
                            got += n;
                        }
                        if (got < want) { remaining -= got; break; }
                        fileMd.update(buffer, 0, want);
                        Cipher c = newCipher(Cipher.ENCRYPT_MODE, key,
                                segmentNonce(nonce, segIndex), segmentAad(aadBase, segIndex));
                        dataOut.write(c.doFinal(buffer, 0, want));
                        remaining -= want;
                        doneBytes += want;
                        segIndex++;
                    } else {
                        int toRead = (int) Math.min(BUFFER_SIZE, remaining);
                        int n = in.read(buffer, 0, toRead);
                        if (n < 0) break;
                        fileMd.update(buffer, 0, n);
                        remaining -= n;
                        dataOut.write(buffer, 0, n);
                        doneBytes += n;
                    }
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
                // كشف تغيّر حجم المصدر أثناء النسخ (قراءة إضافية واحدة)
                if (in.read() != -1) {
                    throw new IOException("تغيّر حجم الملف أثناء النسخ: " + e.relativePath);
                }
            } catch (IOException ioe) {
                throw ioe;
            } catch (Exception ex) {
                throw new IOException("فشل نسخ الملف: " + e.relativePath + " (" + ex.getMessage() + ")", ex);
            } finally {
                if (in != null) {
                    try { in.close(); } catch (IOException ignored) {}
                }
            }

            byte[] fileSha = fileMd.digest();
            footerShas.add(fileSha);
            indexMd.update(fileSha);
            fileIndex++;
            if (listener != null) {
                listener.onProgress(doneBytes, originalTotalSize, e.relativePath);
                lastNotifyMs = System.currentTimeMillis();
            }
        }

        // 4. التذييل: فهرس البصمات + بصمته + علامة النهاية
        for (byte[] sha : footerShas) {
            dataOut.write(sha);
        }
        dataOut.write(indexMd.digest());
        dataOut.write(VaultFormat.FOOTER_MAGIC);
        dataOut.flush();

        VaultStats stats = new VaultStats();
        stats.folderCount = folderCount;
        stats.fileCount = fileCount;
        stats.originalTotalSize = originalTotalSize;
        stats.creationTime = System.currentTimeMillis();
        return stats;
    }

    private static long querySize(ContentResolver resolver, Uri uri) {
        android.database.Cursor c = null;
        try {
            c = resolver.query(uri, new String[]{OpenableColumns.SIZE}, null, null, null);
            if (c != null && c.moveToFirst()) return c.getLong(0);
        } catch (Throwable ignored) {
        } finally {
            if (c != null) {
                try { c.close(); } catch (Throwable ignored) {}
            }
        }
        return -1;
    }

    public static SecretKey deriveKey(char[] password, byte[] salt, int iterations) throws IOException {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
            return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
        } catch (Exception e) {
            throw new IOException("فشل اشتقاق مفتاح التشفير", e);
        }
    }

    public static Cipher newCipher(int mode, SecretKey key, byte[] nonce, byte[] aad) throws IOException {
        try {
            Cipher cipher;
            try {
                // Conscrypt (AndroidOpenSSL) يسرّع AES-GCM بتعليمات ARMv8 إن وُجد،
                // وإلا نعود للافتراضي. مهم جداً لسرعة النسخ المشفر الكبيرة.
                cipher = Cipher.getInstance("AES/GCM/NoPadding", "AndroidOpenSSL");
            } catch (java.security.NoSuchProviderException e) {
                cipher = Cipher.getInstance("AES/GCM/NoPadding");
            }
            cipher.init(mode, key, new GCMParameterSpec(VaultFormat.GCM_TAG_BITS, nonce));
            if (aad != null) cipher.updateAAD(aad);
            return cipher;
        } catch (Exception e) {
            throw new IOException("فشل تهيئة التشفير AES-GCM", e);
        }
    }

    /** نون مقطع GCM: نون الملف الأساسي مع XOR لآخر 4 بايت برقم المقطع. */
    public static byte[] segmentNonce(byte[] baseNonce, int segmentIndex) {
        byte[] n = baseNonce.clone();
        int v = ByteBuffer.wrap(n, 8, 4).getInt() ^ segmentIndex;
        ByteBuffer.wrap(n).putInt(8, v);
        return n;
    }

    /** AAD مقطع GCM: AAD الملف الأساسي + رقم المقطع. */
    public static byte[] segmentAad(byte[] baseAad, int segmentIndex) {
        byte[] a = java.util.Arrays.copyOf(baseAad, baseAad.length + 4);
        ByteBuffer.wrap(a).putInt(baseAad.length, segmentIndex);
        return a;
    }

    static byte[] buildAad(byte[] header, byte[] extBlock, byte[] cryptoBlock,
                           String path, int fileIndex) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(header);
        if (extBlock != null) baos.write(extBlock);
        if (cryptoBlock != null) baos.write(cryptoBlock);
        baos.write(path.getBytes("UTF-8"));
        baos.write(ByteBuffer.allocate(4).putInt(fileIndex).array());
        return baos.toByteArray();
    }

    private static byte[] buildExtBlock(int flags) {
        // extLen(4) + flags(4) + volumeIndex(2) + volumeCount(2) = 12 بايت.
        // حقول الجزء محجوزة للتقسيم/الاستئناف مستقبلاً (المرحلة C) دون كسر الصيغة.
        return ByteBuffer.allocate(VaultFormat.EXT_BLOCK_SIZE)
                .putInt(VaultFormat.EXT_BLOCK_SIZE)
                .putInt(flags)
                .putShort((short) 0)
                .putShort((short) 1)
                .array();
    }

    private static byte[] buildHeader(int folderCount, int fileCount, long originalTotalSize, int version) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(VaultFormat.HEADER_TOTAL_SIZE);
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write(VaultFormat.MAGIC);                       // 4 بايت
        dos.writeInt(version);                              // 4 بايت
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
