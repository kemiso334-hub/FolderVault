package com.shiati.foldervault.transfer;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.nio.ByteBuffer;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * تشفير جلسة النقل المباشر: تبادل مفاتيح ECDH (X25519 إن توفر وإلا P-256)،
 * اشتقاق مفتاح جلسة HKDF-SHA256، ورمز تحقق قصير (SAS) يقارنه المستخدم
 * على الجهازين قبل بدء أي بيانات. التيارات المشفرة مقطّعة AES-256-GCM
 * (1MB لكل مقطع، نون مشتق لكل مقطع) بذاكرة محدودة.
 */
public final class TransferCrypto {
    public static final int ALG_X25519 = 1;
    public static final int ALG_EC_P256 = 2;
    private static final int SEGMENT_SIZE = 1024 * 1024;
    private static final int TAG_BYTES = 16;

    private TransferCrypto() {}

    public static final class KeyData {
        public final KeyPair pair;
        public final int algId;
        public final String algName;
        KeyData(KeyPair pair, int algId, String algName) {
            this.pair = pair; this.algId = algId; this.algName = algName;
        }
        public byte[] publicEncoded() { return pair.getPublic().getEncoded(); }
    }

    public static final class Session {
        public final SecretKey key;
        public final byte[] baseNonce;
        public final byte[] sessionId;
        public final String sasCode;
        public final byte[] peerPublicEncoded;
        Session(SecretKey key, byte[] baseNonce, byte[] sessionId, String sasCode, byte[] peerPublicEncoded) {
            this.key = key; this.baseNonce = baseNonce; this.sessionId = sessionId; this.sasCode = sasCode;
            this.peerPublicEncoded = peerPublicEncoded;
        }
    }

    public static KeyData generateKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("X25519");
            return new KeyData(g.generateKeyPair(), ALG_X25519, "X25519");
        } catch (Exception ignored) {
            // API < 30 أو مزوّد لا يدعم X25519: بديل P-256 عبر EC
        }
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
            return new KeyData(g.generateKeyPair(), ALG_EC_P256, "EC");
        } catch (Exception e) {
            throw new IllegalStateException("لا يمكن توليد مفتاح جلسة على هذا الجهاز", e);
        }
    }

    public static PublicKey decodePublic(int algId, byte[] encoded) throws IOException {
        String alg = algId == ALG_X25519 ? "X25519" : "EC";
        try {
            return KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(encoded));
        } catch (Exception e) {
            throw new IOException("مفتاح جلسة الطرف الآخر غير صالح", e);
        }
    }

    private static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int outLen) throws IOException {
        try {
            Mac hmac = Mac.getInstance("HmacSHA256");
            byte[] hkdfSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
            hmac.init(new SecretKeySpec(hkdfSalt, "HmacSHA256"));
            byte[] prk = hmac.doFinal(ikm);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] t = new byte[0];
            int counter = 1;
            while (out.size() < outLen) {
                hmac.init(new SecretKeySpec(prk, "HmacSHA256"));
                hmac.update(t);
                hmac.update(info);
                hmac.update((byte) counter);
                t = hmac.doFinal();
                out.write(t, 0, Math.min(t.length, outLen - out.size()));
                counter++;
            }
            return out.toByteArray();
        } catch (Exception e) {
            throw new IOException("فشل اشتقاق مفتاح الجلسة (HKDF)", e);
        }
    }

    /**
     * مصافحة: الخادم (المستقبل) يرسل sessionId+mفتاحه العام، والعميل يرد بمفتاحه.
     * تُستدعى من الطرفين؛ الكتابة قبل القراءة عند الخادم والعكس عند العميل
     * (حجوم صغيرة فلا إقفال).
     */
    public static Session handshake(DataInputStream in, java.io.DataOutputStream out,
                                    KeyData mine, byte[] sessionIdIfServer, boolean isServer)
            throws IOException {
        byte[] sessionId;
        int peerAlgId;
        byte[] peerPub;
        if (isServer) {
            sessionId = sessionIdIfServer;
            out.write(sessionId);
            out.writeByte(mine.algId);
            byte[] pub = mine.publicEncoded();
            out.writeInt(pub.length);
            out.write(pub);
            out.flush();
            peerAlgId = in.readUnsignedByte();
            peerPub = readFullyBytes(in, in.readInt());
        } else {
            sessionId = new byte[16];
            in.readFully(sessionId);
            peerAlgId = in.readUnsignedByte();
            peerPub = readFullyBytes(in, in.readInt());
            out.writeByte(mine.algId);
            byte[] pub = mine.publicEncoded();
            out.writeInt(pub.length);
            out.write(pub);
            out.flush();
        }
        if (peerAlgId != mine.algId) {
            throw new IOException("خوارزميتا تشفير الجهازين غير متوافقتين");
        }
        PublicKey peerKey = decodePublic(peerAlgId, peerPub);
        byte[] shared;
        try {
            KeyAgreement ka = KeyAgreement.getInstance(mine.algName);
            ka.init(mine.pair.getPrivate());
            ka.doPhase(peerKey, true);
            shared = ka.generateSecret();
        } catch (Exception e) {
            throw new IOException("فشل اتفاق المفاتيح (ECDH)", e);
        }
        byte[] keyBytes = hkdf(shared, sessionId,
                "FolderVaultTransfer1/key".getBytes("UTF-8"), 32);
        byte[] nonce = hkdf(shared, sessionId,
                "FolderVaultTransfer1/nonce".getBytes("UTF-8"), 12);
        // رمز تحقق قصير: بصمة السر المشترك ومعرف الجلسة والمفتاحين (مرتبين)
        byte[] pubMine = mine.publicEncoded();
        byte[] first = compareBytes(pubMine, peerPub) <= 0 ? pubMine : peerPub;
        byte[] second = first == pubMine ? peerPub : pubMine;
        String sas;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(shared);
            md.update(sessionId);
            md.update(first);
            md.update(second);
            byte[] h = md.digest();
            long v = ((h[0] & 0xffL) << 24) | ((h[1] & 0xffL) << 16) | ((h[2] & 0xffL) << 8) | (h[3] & 0xffL);
            sas = String.format(Locale.US, "%06d", v % 1000000);
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم", e);
        }
        return new Session(new SecretKeySpec(keyBytes, "AES"), nonce, sessionId, sas, peerPub);
    }

    static int compareBytes(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int d = (a[i] & 0xff) - (b[i] & 0xff);
            if (d != 0) return d;
        }
        return a.length - b.length;
    }

    private static byte[] readFullyBytes(DataInputStream in, int len) throws IOException {
        if (len < 0 || len > 4096) throw new IOException("حجم مفتاح جلسة غير صالح");
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }

    static byte[] segmentNonce(byte[] baseNonce, int seg) {
        byte[] n = baseNonce.clone();
        int v = ByteBuffer.wrap(n, 8, 4).getInt() ^ seg;
        ByteBuffer.wrap(n).putInt(8, v);
        return n;
    }

    static byte[] segmentAad(byte[] sagaId, int seg) {
        byte[] a = Arrays.copyOf(sagaId, sagaId.length + 4);
        ByteBuffer.wrap(a).putInt(sagaId.length, seg);
        return a;
    }

    /** تيار إخراج مشفر مقطعاً: كل 1MB نص صريح تتحول لمقطع GCM مستقل. */
    public static final class SegmentedOutputStream extends OutputStream {
        private final OutputStream raw;
        private final SecretKey key;
        private final byte[] baseNonce;
        private final byte[] sessionId;
        private final OperationControl control;
        private final byte[] buf = new byte[SEGMENT_SIZE];
        private int count = 0;
        private int seg = 0;
        private boolean closed = false;

        public SegmentedOutputStream(OutputStream raw, Session session, OperationControl control) {
            this.raw = raw;
            this.key = session.key;
            this.baseNonce = session.baseNonce;
            this.sessionId = session.sessionId;
            this.control = control;
        }

        private void flushSegment() throws IOException {
            if (control != null) control.checkpoint();
            Cipher c;
            try {
                c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, segmentNonce(baseNonce, seg)));
                c.updateAAD(segmentAad(sessionId, seg));
            } catch (Exception e) {
                throw new IOException("فشل تهيئة تشفير النقل", e);
            }
            byte[] ct;
            try {
                ct = c.doFinal(buf, 0, count);
            } catch (Exception e) {
                throw new IOException("فشل تشفير مقطع النقل", e);
            }
            raw.write(ByteBuffer.allocate(4).putInt(ct.length).array());
            raw.write(ct);
            seg++;
            count = 0;
        }

        @Override
        public void write(int b) throws IOException {
            buf[count++] = (byte) b;
            if (count == buf.length) flushSegment();
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            while (len > 0) {
                int take = Math.min(len, buf.length - count);
                System.arraycopy(b, off, buf, count, take);
                count += take;
                off += take;
                len -= take;
                if (count == buf.length) flushSegment();
            }
        }

        @Override
        public void flush() throws IOException {
            if (count > 0) flushSegment();
            raw.flush();
        }

        @Override
        public void close() throws IOException {
            if (closed) return;
            closed = true;
            try {
                if (count > 0) flushSegment();
            } finally {
                raw.close();
            }
        }
    }

    /** تيار إدخال مشفر مقطعاً: يفك كل مقطع ويفشل عند أي عبث (وسم GCM). */
    public static final class SegmentedInputStream extends InputStream {
        private final DataInputStream raw;
        private final SecretKey key;
        private final byte[] baseNonce;
        private final byte[] sessionId;
        private final OperationControl control;
        private final byte[] plain = new byte[SEGMENT_SIZE];
        private int pos = 0;
        private int limit = 0;
        private int seg = 0;
        private boolean eof = false;

        public SegmentedInputStream(InputStream raw, Session session, OperationControl control) {
            this.raw = raw instanceof DataInputStream ? (DataInputStream) raw : new DataInputStream(new BufferedInputStream(raw, 1024 * 1024));
            this.key = session.key;
            this.baseNonce = session.baseNonce;
            this.sessionId = session.sessionId;
            this.control = control;
        }

        private boolean fill() throws IOException {
            if (pos < limit) return true;
            if (eof) return false;
            if (control != null) control.checkpoint();
            int first = raw.read();
            if (first < 0) { eof = true; return false; }
            byte[] lenBuf = new byte[4];
            lenBuf[0] = (byte) first;
            raw.readFully(lenBuf, 1, 3);
            int ctLen = ByteBuffer.wrap(lenBuf).getInt();
            if (ctLen < TAG_BYTES || ctLen > SEGMENT_SIZE + TAG_BYTES) {
                throw new IOException("مقطع نقل مشفر غير صالح الحجم");
            }
            byte[] ct = new byte[ctLen];
            raw.readFully(ct);
            Cipher c;
            try {
                c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, segmentNonce(baseNonce, seg)));
                c.updateAAD(segmentAad(sessionId, seg));
                byte[] pt = c.doFinal(ct);
                System.arraycopy(pt, 0, plain, 0, pt.length);
                pos = 0;
                limit = pt.length;
            } catch (Exception e) {
                throw new IOException("فشل تحقق تشفير النقل (بيانات تالفة أو معدّلة)", e);
            }
            seg++;
            return limit > 0 || fill();
        }

        @Override
        public int read() throws IOException {
            if (!fill()) return -1;
            return plain[pos++] & 0xff;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) return 0;
            int total = 0;
            while (total < len) {
                if (!fill()) break;
                int take = Math.min(limit - pos, len - total);
                System.arraycopy(plain, pos, b, off + total, take);
                pos += take;
                total += take;
            }
            return total == 0 ? -1 : total;
        }

        @Override
        public int available() { return limit - pos; }

        @Override
        public void close() throws IOException { raw.close(); }
    }

    /** ترميز/فك Base64 نقي (لـ QR) دون أي تبعية أندرويد. */
    private static final char[] B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();

    public static String toBase64(byte[] data) {
        StringBuilder sb = new StringBuilder((data.length + 2) / 3 * 4);
        for (int i = 0; i < data.length; i += 3) {
            int b0 = data[i] & 0xff;
            int b1 = i + 1 < data.length ? data[i + 1] & 0xff : 0;
            int b2 = i + 2 < data.length ? data[i + 2] & 0xff : 0;
            sb.append(B64[b0 >>> 2]);
            sb.append(B64[((b0 & 3) << 4) | (b1 >>> 4)]);
            sb.append(i + 1 < data.length ? B64[((b1 & 15) << 2) | (b2 >>> 6)] : '=');
            sb.append(i + 2 < data.length ? B64[b2 & 63] : '=');
        }
        return sb.toString();
    }

    public static byte[] fromBase64(String s) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        int[] table = new int[128];
        java.util.Arrays.fill(table, -1);
        for (int i = 0; i < B64.length; i++) table[B64[i]] = i;
        int acc = 0, nbits = 0;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '=') break;
            if (ch >= 128 || table[ch] < 0) continue;
            acc = (acc << 6) | table[ch];
            nbits += 6;
            if (nbits >= 8) {
                nbits -= 8;
                out.write((acc >> nbits) & 0xff);
            }
        }
        return out.toByteArray();
    }
}
