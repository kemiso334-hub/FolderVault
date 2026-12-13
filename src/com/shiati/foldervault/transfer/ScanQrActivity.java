package com.shiati.foldervault.transfer;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.util.Size;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;


import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * مسح رمز QR لاقتران النقل المباشر (Camera2 + ZXing) دون أي تبعية خارجية
 * سوى مكتبة ZXing المورّدة داخل المشروع.
 */
public class ScanQrActivity extends android.app.Activity {

    private static final int REQ_CAMERA = 2101;
    private TextureView textureView;
    private HandlerThread bgThread;
    private Handler bgHandler;
    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private ImageReader imageReader;
    private final AtomicBoolean decoding = new AtomicBoolean(false);
    private volatile boolean finished = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        textureView = new TextureView(this);
        textureView.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        TextView hint = new TextView(this);
        hint.setText("وجّه الكاميرا نحو رمز QR الظاهر على الجهاز المستقبِل");
        hint.setTextSize(17);
        hint.setPadding(32, 24, 32, 24);
        root.addView(textureView);
        root.addView(hint);
        setContentView(root);

        if (checkSelfPermission(Manifest.permission.CAMERA)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
        } else {
            startCameraWhenReady();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startCameraWhenReady();
            } else {
                Toast.makeText(this, "إذن الكاميرا مطلوب لمسح رمز QR", Toast.LENGTH_LONG).show();
                finish();
            }
        }
    }

    private void startCameraWhenReady() {
        if (textureView.isAvailable()) {
            openCamera();
        } else {
            textureView.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
                @Override public void onSurfaceTextureAvailable(SurfaceTexture surface, int width, int height) {
                    openCamera();
                }
                @Override public void onSurfaceTextureSizeChanged(SurfaceTexture s, int w, int h) {}
                @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture s) { return true; }
                @Override public void onSurfaceTextureUpdated(SurfaceTexture s) {}
            });
        }
    }

    private void openCamera() {
        bgThread = new HandlerThread("qr-camera");
        bgThread.start();
        bgHandler = new Handler(bgThread.getLooper());
        try {
            CameraManager manager = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
            String cameraId = null;
            Size previewSize = null;
            for (String id : manager.getCameraIdList()) {
                CameraCharacteristics cc = manager.getCameraCharacteristics(id);
                Integer facing = cc.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    cameraId = id;
                    StreamConfigurationMap map = cc.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                    if (map != null) {
                        Size best = null;
                        for (Size s : map.getOutputSizes(ImageFormat.YUV_420_888)) {
                            if (s.getWidth() <= 1280 && s.getHeight() <= 960) {
                                if (best == null || s.getWidth() * s.getHeight() > best.getWidth() * best.getHeight()) best = s;
                            }
                        }
                        previewSize = best;
                    }
                    break;
                }
            }
            if (cameraId == null || previewSize == null) {
                Toast.makeText(this, "لا توجد كاميرا متاحة", Toast.LENGTH_LONG).show();
                finish();
                return;
            }
            final Size size = previewSize;
            imageReader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(new ImageReader.OnImageAvailableListener() {
                @Override public void onImageAvailable(ImageReader reader) {
                    Image image = reader.acquireLatestImage();
                    if (image == null) return;
                    try {
                        if (!decoding.compareAndSet(false, true)) return;
                        try {
                            String text = decode(image);
                            if (text != null) onQrFound(text);
                        } catch (Exception ignored) {
                        } finally {
                            decoding.set(false);
                        }
                    } finally {
                        image.close();
                    }
                }
            }, bgHandler);

            SurfaceTexture tex = textureView.getSurfaceTexture();
            tex.setDefaultBufferSize(size.getWidth(), size.getHeight());
            Surface previewSurface = new Surface(tex);

            manager.openCamera(cameraId, new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice camera) {
                    cameraDevice = camera;
                    try {
                        List<Surface> surfaces = new ArrayList<Surface>();
                        surfaces.add(previewSurface);
                        surfaces.add(imageReader.getSurface());
                        camera.createCaptureSession(surfaces, new CameraCaptureSession.StateCallback() {
                            @Override public void onConfigured(CameraCaptureSession session) {
                                captureSession = session;
                                try {
                                    CaptureRequest.Builder builder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                                    builder.addTarget(previewSurface);
                                    builder.addTarget(imageReader.getSurface());
                                    session.setRepeatingRequest(builder.build(), null, bgHandler);
                                } catch (Exception ignored) {}
                            }
                            @Override public void onConfigureFailed(CameraCaptureSession session) {}
                        }, bgHandler);
                    } catch (CameraAccessException ignored) {}
                }
                @Override public void onDisconnected(CameraDevice camera) { camera.close(); }
                @Override public void onError(CameraDevice camera, int error) {
                    camera.close();
                    if (!finished) { finished = true; finish(); }
                }
            }, bgHandler);
        } catch (Exception e) {
            Toast.makeText(this, "تعذر فتح الكاميرا", Toast.LENGTH_LONG).show();
            finish();
        }
    }

    private String decode(Image image) {
        try {
            Image.Plane yPlane = image.getPlanes()[0];
            byte[] data = new byte[yPlane.getBuffer().remaining()];
            yPlane.getBuffer().get(data);
            frameCount.incrementAndGet();
            String text = decodeYuv(data, image.getWidth(), image.getHeight(), yPlane.getRowStride());
            if (frameCount.get() % 60 == 0) {
                android.util.Log.d("ScanQr", "frames=" + frameCount.get()
                        + " size=" + image.getWidth() + "x" + image.getHeight()
                        + " stride=" + yPlane.getRowStride()
                        + " found=" + (text != null));
            }
            return text;
        } catch (Exception e) {
            return null;
        }
    }

    private static final java.util.concurrent.atomic.AtomicInteger frameCount =
            new java.util.concurrent.atomic.AtomicInteger(0);

    /**
     * فك QR من بيانات YUV (المستوى Y) بمحاولات متعددة: عادي، مدوّر 90°،
     * ومعكوس الألوان — لأن مستشعر الكاميرا يعطي إطاراً أفقياً دائماً.
     * توقيع ZXing 3.5.3: (data, dataWidth=stride, dataHeight, left=0, top=0, width, height, reverse).
     */
    public static String decodeYuv(byte[] data, int w, int h, int stride) {
        try {
            com.google.zxing.LuminanceSource base =
                    new PlanarYUVLuminanceSource(data, stride, h, 0, 0, w, h, false);
            Map<DecodeHintType, Object> hints = new EnumMap<DecodeHintType, Object>(DecodeHintType.class);
            hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
            String text = tryDecodeVariant(base, hints);
            if (text != null) return text;
            try {
                text = tryDecodeVariant(base.rotateCounterClockwise(), hints);
                if (text != null) return text;
            } catch (Throwable ignored) {
                // بعض مصادر الإضاءة لا تدعم التدوير؛ نتجاوزها
            }
            try {
                text = tryDecodeVariant(base.invert(), hints);
                if (text != null) return text;
            } catch (Throwable ignored) {
            }
            return null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String tryDecodeVariant(com.google.zxing.LuminanceSource src,
                                           Map<DecodeHintType, Object> hints) {
        try {
            Result result = new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(src)), hints);
            String text = result.getText();
            return text != null && text.startsWith("FV1|") ? text : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private void onQrFound(final String text) {
        if (finished) return;
        finished = true;
        runOnUiThread(new Runnable() {
            @Override public void run() {
                try {
                    Vibrator vib = (Vibrator) getSystemService(Context.VIBRATOR_SERVICE);
                    if (vib != null) vib.vibrate(VibrationEffect.createOneShot(120, VibrationEffect.DEFAULT_AMPLITUDE));
                } catch (Exception ignored) {}
                Intent intent = new Intent();
                intent.putExtra("payload", text);
                setResult(RESULT_OK, intent);
                finish();
            }
        });
    }

    @Override
    protected void onDestroy() {
        finished = true;
        try { if (captureSession != null) captureSession.close(); } catch (Exception ignored) {}
        try { if (cameraDevice != null) cameraDevice.close(); } catch (Exception ignored) {}
        try { if (imageReader != null) imageReader.close(); } catch (Exception ignored) {}
        if (bgThread != null) bgThread.quitSafely();
        super.onDestroy();
    }

    // إبقاء استيراد View مستخدماً ضمنياً (تخطيط برمجي)
    @SuppressWarnings("unused")
    private View unusedViewRef() { return textureView; }
}
