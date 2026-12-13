import com.google.zxing.BarcodeFormat;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.shiati.foldervault.transfer.ScanQrActivity;
import java.util.Arrays;

public class ScanQrTest {
    static void check(boolean c, String m) { if (!c) throw new AssertionError(m); System.out.println("PASS: " + m); }

    // Render BitMatrix centered into w*h luma (255=white bg, 0=black modules)
    static byte[] render(BitMatrix matrix, int w, int h) {
        byte[] out = new byte[w * h];
        Arrays.fill(out, (byte) 255);
        int mw = matrix.getWidth(), mh = matrix.getHeight();
        int scale = Math.max(1, Math.min(w / mw, h / mh));
        int ox = (w - mw * scale) / 2, oy = (h - mh * scale) / 2;
        for (int y = 0; y < mh; y++) for (int x = 0; x < mw; x++) {
            if (!matrix.get(x, y)) continue;
            for (int dy = 0; dy < scale; dy++) for (int dx = 0; dx < scale; dx++) {
                out[(oy + y * scale + dy) * w + (ox + x * scale + dx)] = 0;
            }
        }
        return out;
    }

    static byte[] withStride(byte[] luma, int w, int h, int stride) {
        byte[] out = new byte[stride * h];
        Arrays.fill(out, (byte) 128);
        for (int y = 0; y < h; y++) System.arraycopy(luma, y * w, out, y * stride, w);
        return out;
    }

    static byte[] rotateCW(byte[] src, int w, int h) {
        byte[] dst = new byte[w * h];
        for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
            dst[x * h + (h - 1 - y)] = src[y * w + x];
        }
        return dst;
    }

    static byte[] invert(byte[] src) {
        byte[] o = new byte[src.length];
        for (int i = 0; i < src.length; i++) o[i] = (byte) (255 - (src[i] & 0xff));
        return o;
    }

    public static void main(String[] args) throws Exception {
        String payload = "FV1|192.168.1.50|54321|AAAAAAAAAAAAAAAAAAAAAA==|QUJDREVGRw==|1";
        BitMatrix matrix = new QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 0, 0);
        int W = 640, H = 480, STRIDE = W + 16;

        byte[] luma = render(matrix, W, H);
        String decoded = ScanQrActivity.decodeYuv(withStride(luma, W, H, STRIDE), W, H, STRIDE);
        check(payload.equals(decoded), "landscape decode with padded stride");

        byte[] rotated = rotateCW(luma, W, H); // now 480x640
        int RW = H, RH = W, RSTRIDE = RW + 8;
        String decoded2 = ScanQrActivity.decodeYuv(withStride(rotated, RW, RH, RSTRIDE), RW, RH, RSTRIDE);
        check(payload.equals(decoded2), "rotated 90 CW decode (portrait buffer)");

        byte[] inv = invert(luma);
        String decoded3 = ScanQrActivity.decodeYuv(withStride(inv, W, H, STRIDE), W, H, STRIDE);
        check(payload.equals(decoded3), "inverted decode");

        byte[] garbage = new byte[STRIDE * H];
        Arrays.fill(garbage, (byte) 128);
        check(ScanQrActivity.decodeYuv(garbage, W, H, STRIDE) == null, "blank frame returns null (no crash)");

        System.out.println("ALL QR DECODE TESTS PASSED");
    }
}
