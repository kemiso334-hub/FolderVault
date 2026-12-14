package com.shiati.foldervault.transfer;

import android.app.ProgressDialog;
import android.content.ContentResolver;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.Uri;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.wifi.WifiManager;
import android.net.wifi.WifiNetworkSpecifier;
import android.os.Build;
import android.os.Environment;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import android.app.Activity;
import android.app.AlertDialog;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.common.BitMatrix;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * النقل المباشر بين جهازين عبر Wi-Fi محلي: إرسال مجلدات/ملفات/نسخ .fvault
 * أو استقبالها، باتصال TCP مشفر (ECDH + AES-256-GCM مقطّع) واقتران QR،
 * مع تقدم وإيقاف/استئناف وإلغاء واستئناف بعد الانقطاع على مستوى الملف.
 */
public class TransferActivity extends Activity {

    private static final int REQ_ADD_TREES = 2001;
    private static final int REQ_ADD_FILES = 2002;
    private static final int REQ_ADD_BACKUPS = 2003;
    private static final int REQ_DEST_TREE = 2004;
    private static final int REQ_SCAN_QR = 2005;

    private final OperationControl opControl = new OperationControl();
    private final ArrayList<TransferProtocol.TransferEntry> sendEntries = new ArrayList<TransferProtocol.TransferEntry>();
    private final ArrayList<Uri> sendTreeUris = new ArrayList<Uri>();
    private Uri destTreeUri = null;

    private TextView statusText;
    private TextView sourcesText;
    private Button resumeSendBtn;
    private TextView destText;
    private ProgressDialog progressDialog;
    private ServerSocket serverSocket;
    private Socket activeSocket;
    private PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private SafSink receiveSink;
    private Network boundNetwork;
    private WifiManager.LocalOnlyHotspotReservation localReservation;
    private boolean pendingDirectReceive = false;
    private String pendingDirectSsid;
    private String pendingDirectPass;
    private String pendingDirectIp = null;
    private int pendingDirectPort = -1;
    private byte[] pendingDirectSessionId;
    private byte[] pendingDirectPub;
    private volatile boolean receiving = false;

    private static final int MODE_SEND = 1;
    private static final int MODE_RECEIVE = 2;
    private int mode = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
    }

    // ---------- الواجهة ----------

    private Button bigButton(String label, View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(17);
        b.setAllCaps(false);
        b.setPadding(16, 24, 16, 24);
        b.setOnClickListener(listener);
        return b;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(40, 40, 40, 40);

        TextView title = new TextView(this);
        title.setText("النقل المباشر بين جهازين");
        title.setTextSize(26);
        title.setGravity(Gravity.CENTER);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("نقل المجلدات والملفات أو نسخ FolderVault الاحتياطية مباشرة عبر Wi-Fi المحلي — دون إنترنت");
        subtitle.setTextSize(14);
        subtitle.setGravity(Gravity.CENTER);
        subtitle.setPadding(0, 8, 0, 24);
        root.addView(subtitle);

        final LinearLayout sendBox = new LinearLayout(this);
        sendBox.setOrientation(LinearLayout.VERTICAL);
        sendBox.setVisibility(View.GONE);
        sendBox.addView(bigButton("إضافة مجلدات", new View.OnClickListener() {
            @Override public void onClick(View v) { pickTrees(); }
        }));
        sendBox.addView(bigButton("إضافة ملفات", new View.OnClickListener() {
            @Override public void onClick(View v) { pickFiles(false); }
        }));
        sendBox.addView(bigButton("إضافة نسخ احتياطية (.fvault)", new View.OnClickListener() {
            @Override public void onClick(View v) { pickFiles(true); }
        }));
        sourcesText = new TextView(this);
        sourcesText.setTextSize(15);
        sourcesText.setPadding(0, 16, 0, 16);
        sendBox.addView(sourcesText);
        resumeSendBtn = bigButton("استئناف النقل السابق", new View.OnClickListener() {
            @Override public void onClick(View v) { loadSendState(); }
        });
        resumeSendBtn.setVisibility(hasSendState() ? View.VISIBLE : View.GONE);
        sendBox.addView(resumeSendBtn);
        sendBox.addView(bigButton("مسح QR والاتصال بالجهاز المستقبِل", new View.OnClickListener() {
            @Override public void onClick(View v) { startActivityForResult(new Intent(TransferActivity.this, ScanQrActivity.class), REQ_SCAN_QR); }
        }));
        sendBox.addView(bigButton("اتصال يدوي (IP والمنفذ)", new View.OnClickListener() {
            @Override public void onClick(View v) { showManualConnectDialog(); }
        }));

        final LinearLayout receiveBox = new LinearLayout(this);
        receiveBox.setOrientation(LinearLayout.VERTICAL);
        receiveBox.setVisibility(View.GONE);
        destText = new TextView(this);
        destText.setTextSize(15);
        destText.setPadding(0, 8, 0, 16);
        receiveBox.addView(destText);
        receiveBox.addView(bigButton("اختيار مجلد الحفظ", new View.OnClickListener() {
            @Override public void onClick(View v) {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
                intent.addCategory(Intent.CATEGORY_DEFAULT);
                startActivityForResult(intent, REQ_DEST_TREE);
            }
        }));
        receiveBox.addView(bigButton("بدء الاستقبال", new View.OnClickListener() {
            @Override public void onClick(View v) { startReceive(); }
        }));
        receiveBox.addView(bigButton("استقبال عبر اتصال مباشر (نقطة اتصال)", new View.OnClickListener() {
            @Override public void onClick(View v) { startReceiveDirect(); }
        }));

        root.addView(bigButton("إرسال", new View.OnClickListener() {
            @Override public void onClick(View v) {
                mode = MODE_SEND;
                sendBox.setVisibility(View.VISIBLE);
                receiveBox.setVisibility(View.GONE);
                updateSourcesSummary();
            }
        }));
        root.addView(bigButton("استقبال", new View.OnClickListener() {
            @Override public void onClick(View v) {
                mode = MODE_RECEIVE;
                receiveBox.setVisibility(View.VISIBLE);
                sendBox.setVisibility(View.GONE);
                updateDestSummary();
            }
        }));
        root.addView(sendBox);
        root.addView(receiveBox);

        statusText = new TextView(this);
        statusText.setTextSize(15);
        statusText.setPadding(0, 24, 0, 0);
        root.addView(statusText);

        Button back = bigButton("عودة", new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        root.addView(back);

        setContentView(new android.widget.ScrollView(this) {{
            addView(root);
        }});
        updateSourcesSummary();
        updateDestSummary();
    }

    private void setStatus(final String msg) {
        runOnUiThread(new Runnable() {
            @Override public void run() {
                if (statusText != null) statusText.setText(msg);
            }
        });
    }

    private void updateSourcesSummary() {
        if (sourcesText == null) return;
        long total = 0;
        int files = 0;
        for (TransferProtocol.TransferEntry e : sendEntries) {
            if (!e.isFolder) { total += e.size; files++; }
        }
        sourcesText.setText("المختار: " + files + " ملف — الحجم الكلي " + formatSize(total));
    }

    private void updateDestSummary() {
        if (destText == null) return;
        destText.setText(destTreeUri == null
                ? "لم يُختر مجلد حفظ بعد."
                : "مكان الحفظ: " + String.valueOf(destTreeUri.getLastPathSegment()));
    }

    private static String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " بايت";
        if (bytes < 1024 * 1024) return (bytes / 1024) + " كيلوبايت";
        if (bytes < 1024L * 1024 * 1024) return String.format(java.util.Locale.US, "%.1f ميجابايت", bytes / 1048576.0);
        return String.format(java.util.Locale.US, "%.2f جيجابايت", bytes / 1073741824.0);
    }

    // ---------- حفظ/استعادة جلسة الإرسال (استئناف بعد الإغلاق وإعادة التشغيل) ----------

    private File sendStateFile() {
        return new File(getFilesDir(), "transfer-send-state.txt");
    }

    private boolean hasSendState() {
        try { return sendStateFile().length() > 0; } catch (Exception e) { return false; }
    }

    private void saveSendState() {
        try {
            StringBuilder sb = new StringBuilder();
            for (TransferProtocol.TransferEntry e : sendEntries) {
                sb.append(e.path.replace("\u001f", " ")).append("\u001f")
                        .append(e.size).append("\u001f")
                        .append(e.modified).append("\u001f")
                        .append(e.isFolder ? 1 : 0).append("\u001f")
                        .append(e.source == null ? "" : e.source.toString())
                        .append("\n");
            }
            File f = sendStateFile();
            File tmp = new File(f.getParentFile(), f.getName() + ".tmp");
            try (FileOutputStream o = new FileOutputStream(tmp)) {
                o.write(sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            if (f.exists()) f.delete();
            tmp.renameTo(f);
        } catch (Exception ignored) {}
    }

    private void clearSendState() {
        try { sendStateFile().delete(); } catch (Exception ignored) {}
        if (resumeSendBtn != null) resumeSendBtn.setVisibility(View.GONE);
    }

    private void loadSendState() {
        try {
            java.util.List<String> lines = java.nio.file.Files.readAllLines(
                    sendStateFile().toPath(), java.nio.charset.StandardCharsets.UTF_8);
            ArrayList<TransferProtocol.TransferEntry> loaded = new ArrayList<TransferProtocol.TransferEntry>();
            for (String line : lines) {
                if (line.isEmpty()) continue;
                String[] parts = line.split("\u001f", -1);
                if (parts.length < 5) continue;
                Object src = parts[4].isEmpty() ? null : Uri.parse(parts[4]);
                loaded.add(new TransferProtocol.TransferEntry(parts[0],
                        Long.parseLong(parts[1]), Long.parseLong(parts[2]),
                        "1".equals(parts[3]), src));
            }
            if (!loaded.isEmpty()) {
                sendEntries.clear();
                sendEntries.addAll(loaded);
                updateSourcesSummary();
                setStatus("تمت استعادة جلسة النقل السابق (" + loaded.size() + " إدخالاً). اتصل بالمستقبِل للاستئناف.");
            }
        } catch (Exception e) {
            setStatus("تعذر استعادة جلسة النقل السابقة: " + e.getMessage());
        }
    }

    // ---------- منتقيات SAF ----------

    private void pickTrees() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addCategory(Intent.CATEGORY_DEFAULT);
        startActivityForResult(intent, REQ_ADD_TREES);
    }

    private void pickFiles(boolean backupsOnly) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        startActivityForResult(intent, backupsOnly ? REQ_ADD_BACKUPS : REQ_ADD_FILES);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null) return;
        Uri uri = data.getData();
        if (requestCode == REQ_ADD_TREES && uri != null) {
            int flags = data.getFlags() & (Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            if (flags != 0) {
                try { getContentResolver().takePersistableUriPermission(uri, flags); } catch (Exception ignored) {}
            }
            if (!sendTreeUris.contains(uri)) sendTreeUris.add(uri);
            buildSendEntriesAsync();
        } else if (requestCode == REQ_ADD_FILES || requestCode == REQ_ADD_BACKUPS) {
            int flags = data.getFlags() & (Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            if (flags != 0 && uri != null) {
                try { getContentResolver().takePersistableUriPermission(uri, flags); } catch (Exception ignored) {}
            }
            ArrayList<Uri> uris = new ArrayList<Uri>();
            if (uri != null) uris.add(uri);
            if (data.getClipData() != null) {
                for (int i = 0; i < data.getClipData().getItemCount(); i++) uris.add(data.getClipData().getItemAt(i).getUri());
            }
            addSingleFiles(uris, requestCode == REQ_ADD_BACKUPS);
        } else if (requestCode == REQ_DEST_TREE && uri != null) {
            int flags = data.getFlags() & (Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            if (flags != 0) {
                try { getContentResolver().takePersistableUriPermission(uri, flags); } catch (Exception ignored) {}
            }
            destTreeUri = uri;
            updateDestSummary();
        } else if (requestCode == REQ_SCAN_QR) {
            String payload = data.getStringExtra("payload");
            if (payload != null) connectFromQrPayload(payload);
        }
    }

    private void addSingleFiles(final ArrayList<Uri> uris, final boolean backupsOnly) {
        setStatus("جارٍ قراءة الملفات المختارة...");
        new Thread(new Runnable() {
            @Override public void run() {
                int skipped = 0;
                for (Uri u : uris) {
                    try {
                        String name = queryColumn(u, OpenableColumns.DISPLAY_NAME);
                        if (name == null) name = u.getLastPathSegment();
                        if (name == null) { skipped++; continue; }
                        if (backupsOnly && !name.toLowerCase(java.util.Locale.US).endsWith(".fvault")) { skipped++; continue; }
                        long size = querySize(u);
                        long modified = queryLong(u, DocumentsContract.Document.COLUMN_LAST_MODIFIED);
                        String path = dedupePath(name);
                        sendEntries.add(new TransferProtocol.TransferEntry(path, size, modified, false, u));
                    } catch (Exception e) {
                        skipped++;
                    }
                }
                final int sk = skipped;
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        updateSourcesSummary();
                        setStatus(sk > 0 ? ("أُضيفت الملفات (تخطي " + sk + ").") : "أُضيفت الملفات.");
                    }
                });
            }
        }).start();
    }

    private String dedupePath(String name) {
        HashSet<String> used = new HashSet<String>();
        for (TransferProtocol.TransferEntry e : sendEntries) used.add(e.path);
        if (!used.contains(name)) return name;
        String stem = name, ext = "";
        int dot = name.lastIndexOf('.');
        if (dot > 0) { stem = name.substring(0, dot); ext = name.substring(dot); }
        int i = 2;
        String candidate;
        do { candidate = stem + " (" + i + ")" + ext; i++; } while (used.contains(candidate));
        return candidate;
    }

    private void buildSendEntriesAsync() {
        setStatus("جارٍ مسح المجلدات المختارة...");
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    for (Uri tree : sendTreeUris) {
                        String rootName = treeRootName(tree);
                        scanTree(tree, DocumentsContract.getTreeDocumentId(tree), rootName, sendEntries);
                    }
                    dedupePaths(sendEntries);
                    runOnUiThread(new Runnable() {
                        @Override public void run() {
                            updateSourcesSummary();
                            setStatus("تم تجهيز الملفات للإرسال.");
                        }
                    });
                } catch (Exception e) {
                    setStatus("فشل مسح المجلدات: " + e.getMessage());
                }
            }
        }).start();
    }

    private void dedupePaths(ArrayList<TransferProtocol.TransferEntry> list) {
        HashSet<String> used = new HashSet<String>();
        for (TransferProtocol.TransferEntry e : list) {
            String name = e.path;
            if (used.add(name)) continue;
            String stem = name, ext = "";
            int dot = name.lastIndexOf('.');
            if (dot > 0 && !e.isFolder) { stem = name.substring(0, dot); ext = name.substring(dot); }
            int i = 2;
            String candidate;
            do { candidate = stem + " (" + i + ")" + ext; i++; } while (!used.add(candidate));
            e.path = candidate;
        }
    }

    private String treeRootName(Uri treeUri) {
        try {
            Uri docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, DocumentsContract.getTreeDocumentId(treeUri));
            String n = queryColumn(docUri, DocumentsContract.Document.COLUMN_DISPLAY_NAME);
            if (n != null && !n.isEmpty()) return n;
        } catch (Exception ignored) {}
        String id = DocumentsContract.getTreeDocumentId(treeUri);
        int c = id.lastIndexOf(':');
        return c >= 0 ? id.substring(c + 1) : id;
    }

    private void scanTree(Uri treeUri, String docId, String relPath, ArrayList<TransferProtocol.TransferEntry> out) {
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId);
        Cursor c = null;
        try {
            c = getContentResolver().query(childrenUri, new String[]{
                    DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                    DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_MIME_TYPE,
                    DocumentsContract.Document.COLUMN_SIZE,
                    DocumentsContract.Document.COLUMN_LAST_MODIFIED}, null, null, null);
            if (c == null) return;
            while (c.moveToNext()) {
                String childId = c.getString(0);
                String name = c.getString(1);
                String mime = c.getString(2);
                long size = c.getLong(3);
                long modified = c.getLong(4);
                if (name == null) continue;
                String childRel = relPath.isEmpty() ? name : relPath + "/" + name;
                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) {
                    out.add(new TransferProtocol.TransferEntry(childRel, 0, modified, true, null));
                    scanTree(treeUri, childId, childRel, out);
                } else {
                    Uri docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, childId);
                    out.add(new TransferProtocol.TransferEntry(childRel, size, modified, false, docUri));
                }
            }
        } catch (Exception e) {
            // تجاهل أخطاء المجلدات الفرعية غير المقروءة
        } finally {
            if (c != null) { try { c.close(); } catch (Exception ignored) {} }
        }
    }

    /** تحويل URI مستند إلى مسار ملف عادي عند الإمكان (للقراءة المباشرة السريعة). */
    private File resolvePlainPath(Uri uri) {
        try {
            String auth = uri.getAuthority();
            if (auth != null && auth.contains("media")) {
                Cursor c = null;
                try {
                    c = getContentResolver().query(uri,
                            new String[]{android.provider.MediaStore.MediaColumns.DATA}, null, null, null);
                    if (c != null && c.moveToFirst()) {
                        String data = c.getString(0);
                        if (data != null) return new File(data);
                    }
                } finally {
                    if (c != null) { try { c.close(); } catch (Exception ignored) {} }
                }
                return null;
            }
            String docId = DocumentsContract.getDocumentId(uri);
            int colon = docId.indexOf(':');
            if (colon < 0) return null;
            String vol = docId.substring(0, colon);
            String rel = docId.substring(colon + 1);
            File base = "primary".equals(vol)
                    ? Environment.getExternalStorageDirectory()
                    : new File("/storage/" + vol);
            return rel.isEmpty() ? base : new File(base, rel);
        } catch (Exception e) {
            return null;
        }
    }

    private String queryColumn(Uri uri, String column) {
        Cursor c = null;
        try {
            c = getContentResolver().query(uri, new String[]{column}, null, null, null);
            if (c != null && c.moveToFirst()) return c.getString(0);
        } catch (Exception ignored) {
        } finally {
            if (c != null) { try { c.close(); } catch (Exception ignored) {} }
        }
        return null;
    }

    private long querySize(Uri uri) {
        String s = queryColumn(uri, OpenableColumns.SIZE);
        if (s == null) return 0;
        try { return Long.parseLong(s); } catch (Exception e) { return 0; }
    }

    private long queryLong(Uri uri, String column) {
        Cursor c = null;
        try {
            c = getContentResolver().query(uri, new String[]{column}, null, null, null);
            if (c != null && c.moveToFirst()) return c.getLong(0);
        } catch (Exception ignored) {
        } finally {
            if (c != null) { try { c.close(); } catch (Exception ignored) {} }
        }
        return 0;
    }

    // ---------- حوارا الاتصال اليدوي وQR ----------

    private void showManualConnectDialog() {
        final EditText ipField = new EditText(this);
        ipField.setHint("عنوان IP للجهاز المستقبِل");
        final EditText portField = new EditText(this);
        portField.setHint("المنفذ");
        portField.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(48, 24, 48, 8);
        box.addView(ipField);
        box.addView(portField);
        new AlertDialog.Builder(this)
                .setTitle("اتصال يدوي")
                .setView(box)
                .setPositiveButton("اتصال", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        String ip = ipField.getText().toString().trim();
                        int port = -1;
                        try { port = Integer.parseInt(portField.getText().toString().trim()); } catch (Exception ignored) {}
                        if (ip.isEmpty() || port <= 0) {
                            Toast.makeText(TransferActivity.this, "أدخل IP ومنفذاً صحيحين", Toast.LENGTH_SHORT).show();
                            return;
                        }
                        connectToReceiver(ip, port, null, null);
                    }
                })
                .setNegativeButton("إلغاء", null)
                .show();
    }

    private void connectFromQrPayload(String payload) {
        if (payload.startsWith("FV1D|")) {
            try {
                String[] parts = payload.split("\\|");
                if (parts.length < 8) throw new IllegalArgumentException("qr");
                connectDirect(parts[1], parts[2], parts[3], Integer.parseInt(parts[4]),
                        TransferCrypto.fromBase64(parts[5]), TransferCrypto.fromBase64(parts[6]));
            } catch (Exception e) {
                Toast.makeText(this, "رمز QR غير صالح للاتصال المباشر", Toast.LENGTH_LONG).show();
            }
            return;
        }
        try {
            // FV1|ip|port|sessionIdB64|pubB64|algId
            String[] parts = payload.split("\\|");
            if (parts.length < 6 || !"FV1".equals(parts[0])) throw new IllegalArgumentException("qr");
            String ip = parts[1];
            int port = Integer.parseInt(parts[2]);
            byte[] sessionId = TransferCrypto.fromBase64(parts[3]);
            byte[] pub = TransferCrypto.fromBase64(parts[4]);
            connectToReceiver(ip, port, sessionId, pub);
        } catch (Exception e) {
            Toast.makeText(this, "رمز QR غير صالح لهذا النوع من الاتصال", Toast.LENGTH_LONG).show();
        }
    }

    // ---------- الإرسال ----------

    private void connectToReceiver(final String ip, final int port,
                                   final byte[] expectedSessionId, final byte[] expectedPub) {
        if (sendEntries.isEmpty()) {
            Toast.makeText(this, "اختر ملفات للإرسال أولاً", Toast.LENGTH_SHORT).show();
            return;
        }
        opControl.reset();
        acquireLocks();
        setStatus("جارٍ الاتصال بالمستقبِل...");
        new Thread(new Runnable() {
            @Override public void run() {
                Socket socket = null;
                try {
                    socket = new Socket();
                    socket.setTcpNoDelay(true);
                    socket.setSendBufferSize(4 * 1024 * 1024);
                    socket.setReceiveBufferSize(4 * 1024 * 1024);
                    socket.connect(new java.net.InetSocketAddress(ip, port), 15000);
                    activeSocket = socket;
                    DataInputStream din = new DataInputStream(socket.getInputStream());
                    DataOutputStream dout = new DataOutputStream(socket.getOutputStream());
                    TransferCrypto.KeyData mine = TransferCrypto.generateKeyPair();
                    TransferCrypto.Session session = TransferCrypto.handshake(din, dout, mine, null, false);
                    if (expectedPub != null && !java.util.Arrays.equals(expectedPub, session.peerPublicEncoded)) {
                        throw new IOException("مفتاح المستقبِل لا يطابق رمز QR — أُوقف الاتصال");
                    }
                    if (!confirmSas(session.sasCode)) {
                        throw new IOException("أُلغي تأكيد رمز التحقق");
                    }
                    saveSendState();
                    setStatus("متصل — جارٍ إرسال الملفات...");
                    showTransferProgress("إرسال الملفات");
                    TransferCrypto.SegmentedOutputStream cout =
                            new TransferCrypto.SegmentedOutputStream(
                                    new java.io.BufferedOutputStream(socket.getOutputStream(), 1024 * 1024), session, opControl);
                    TransferCrypto.SegmentedInputStream cin =
                            new TransferCrypto.SegmentedInputStream(socket.getInputStream(), session, opControl);
                    DataOutputStream sdout = new DataOutputStream(cout);
                    DataInputStream sdin = new DataInputStream(cin);
                    TransferProtocol.Result r = TransferProtocol.send(sdout, sdin, new ArrayList<TransferProtocol.TransferEntry>(sendEntries),
                            new TransferProtocol.Source() {
                                @Override public InputStream open(TransferProtocol.TransferEntry e) throws IOException {
                                    Uri srcUri = (Uri) e.source;
                                    // مسار مباشر أسرع عند توفر إذن كل الملفات (يتجاوز MediaProvider)
                                    if (Build.VERSION.SDK_INT >= 30 && Environment.isExternalStorageManager()) {
                                        File direct = resolvePlainPath(srcUri);
                                        if (direct != null && direct.isFile()) {
                                            return new java.io.BufferedInputStream(new FileInputStream(direct), 1024 * 1024);
                                        }
                                    }
                                    InputStream in = getContentResolver().openInputStream(srcUri);
                                    if (in == null) throw new IOException("لا يمكن فتح مصدر الملف: " + e.path);
                                    return new java.io.BufferedInputStream(in, 1024 * 1024);
                                }
                            }, opControl, progressListener());
                    hideTransferProgress();
                    if (r.failed == 0) clearSendState();
                    setStatus("اكتمل الإرسال: " + r.completed + " ملف" +
                            (r.skippedCompleted > 0 ? "، وتخطي " + r.skippedCompleted + " مكتمل مسبقاً" : "") +
                            (r.failed > 0 ? "، وفشل " + r.failed : ""));
                } catch (Exception e) {
                    hideTransferProgress();
                    String msg = e.getMessage() != null ? e.getMessage() : "";
                    if (e instanceof java.io.EOFException || msg.contains("انقطع") || msg.contains("Connection reset") || msg.contains("Broken pipe")) {
                        setStatus("انقطع الاتصال — أعد الاتصال بنفس الطريقة للاستئناف من حيث توقف");
                    } else {
                        setStatus("فشل الإرسال: " + e.getMessage());
                    }
                } finally {
                    closeSocketQuietly(socket);
                    if (boundNetwork != null) {
                        try {
                            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                            if (cm != null) cm.bindProcessToNetwork(null);
                        } catch (Exception ignored) {}
                        boundNetwork = null;
                    }
                    releaseLocks();
                }
            }
        }).start();
    }

    // ---------- الاستقبال ----------

    private void startReceive() {
        if (destTreeUri == null) {
            Toast.makeText(this, "اختر مجلد الحفظ أولاً", Toast.LENGTH_SHORT).show();
            return;
        }
        if (receiving) return;
        receiving = true;
        opControl.reset();
        acquireLocks();
        setStatus("جارٍ بدء الاستقبال...");
        new Thread(new Runnable() {
            @Override public void run() {
                ServerSocket server = null;
                Socket socket = null;
                try {
                    final TransferCrypto.KeyData mine = TransferCrypto.generateKeyPair();
                    final byte[] sessionId = new byte[16];
                    new java.security.SecureRandom().nextBytes(sessionId);
                    server = new ServerSocket(0);
                    serverSocket = server;
                    final int port = server.getLocalPort();
                    final String ip = findLocalIp();
                    final String payload = "FV1|" + ip + "|" + port + "|"
                            + TransferCrypto.toBase64(sessionId) + "|"
                            + TransferCrypto.toBase64(mine.publicEncoded()) + "|" + mine.algId;
                    runOnUiThread(new Runnable() {
                        @Override public void run() { showQrDialog(payload, ip, port); }
                    });
                    setStatus("بانتظار اتصال المُرسِل...");
                    socket = server.accept();
                    socket.setTcpNoDelay(true);
                    socket.setSendBufferSize(4 * 1024 * 1024);
                    socket.setReceiveBufferSize(4 * 1024 * 1024);
                    activeSocket = socket;
                    serveReceiverConnection(socket, mine, sessionId);
                } catch (Exception e) {
                    hideTransferProgress();
                    setStatus("فشل الاستقبال: " + e.getMessage());
                } finally {
                    receiving = false;
                    if (server != null) { try { server.close(); } catch (Exception ignored) {} }
                    closeSocketQuietly(socket);
                    releaseLocks();
                }
            }
        }).start();
    }


    /** خدمة اتصال مستقبِل واحد بعد القبول: مصافحة، تأكيد SAS، ثم استقبال البروتوكول. */
    private void serveReceiverConnection(Socket socket, TransferCrypto.KeyData mine, byte[] sessionId) throws Exception {
                    DataInputStream din = new DataInputStream(socket.getInputStream());
                    DataOutputStream dout = new DataOutputStream(socket.getOutputStream());
                    TransferCrypto.Session session = TransferCrypto.handshake(din, dout, mine, sessionId, true);
                    if (!confirmSas(session.sasCode)) {
                        throw new IOException("أُلغي تأكيد رمز التحقق");
                    }
                    setStatus("متصل — جارٍ استقبال الملفات...");
                    showTransferProgress("استقبال الملفات");
                    receiveSink = new SafSink(destTreeUri);
                    TransferCrypto.SegmentedInputStream cin =
                            new TransferCrypto.SegmentedInputStream(socket.getInputStream(), session, opControl);
                    TransferCrypto.SegmentedOutputStream cout =
                            new TransferCrypto.SegmentedOutputStream(
                                    new java.io.BufferedOutputStream(socket.getOutputStream(), 1024 * 1024), session, opControl);
                    DataInputStream sdin = new DataInputStream(cin);
                    DataOutputStream sdout = new DataOutputStream(cout);
                    final ArrayList<TransferProtocol.TransferEntry> manifest = new ArrayList<TransferProtocol.TransferEntry>();
                    TransferProtocol.Result r = TransferProtocol.receive(sdin, sdout, receiveSink, opControl,
                            new TransferProtocol.ManifestCallback() {
                                @Override public int onManifest(ArrayList<TransferProtocol.TransferEntry> entries) throws IOException {
                                    return decideCollisionPolicy(entries);
                                }
                            }, progressListener(), manifest);
                    hideTransferProgress();
                    setStatus("اكتمل الاستقبال: " + r.completed + " ملف" +
                            (r.skippedExisting > 0 ? "، وتخطي " + r.skippedExisting + " موجود" : "") +
                            (r.skippedCompleted > 0 ? "، ومكتمل مسبقاً " + r.skippedCompleted : "") +
                            (r.failed > 0 ? "، وفشل " + r.failed : "") +
                            (r.error != null ? " — " + r.error : ""));
    }

    // ---------- الاتصال المباشر (نقطة اتصال محلية بالجهاز) ----------

    private void startReceiveDirect() {
        if (destTreeUri == null) {
            Toast.makeText(this, "اختر مجلد الحفظ أولاً", Toast.LENGTH_SHORT).show();
            return;
        }
        if (receiving) return;
        if (!hasDirectPermission()) {
            pendingDirectReceive = true;
            requestDirectPermission();
            return;
        }
        receiving = true;
        opControl.reset();
        acquireLocks();
        setStatus("جارٍ إنشاء نقطة الاتصال المباشرة...");
        new Thread(new Runnable() {
            @Override public void run() {
                ServerSocket server = null;
                Socket socket = null;
                try {
                    final TransferCrypto.KeyData mine = TransferCrypto.generateKeyPair();
                    final byte[] sessionId = new byte[16];
                    new java.security.SecureRandom().nextBytes(sessionId);
                    server = new ServerSocket(0);
                    serverSocket = server;
                    final int port = server.getLocalPort();
                    final String[] ssidPass = new String[2];
                    boolean started = startLocalHotspot(ssidPass);
                    if (!started) {
                        setStatus("تعذّر إنشاء نقطة الاتصال — التبديل التلقائي للشبكة العادية...");
                        receiving = false;
                        runOnUiThread(new Runnable() {
                            @Override public void run() { startReceive(); }
                        });
                        return;
                    }
                    final String ip = findLocalIp();
                    final String payload = "FV1D|" + ssidPass[0] + "|" + ssidPass[1] + "|" + ip + "|" + port + "|"
                            + TransferCrypto.toBase64(sessionId) + "|"
                            + TransferCrypto.toBase64(mine.publicEncoded()) + "|" + mine.algId;
                    runOnUiThread(new Runnable() {
                        @Override public void run() { showQrDialog(payload, ip, port); }
                    });
                    setStatus("بانتظار اتصال المُرسِل عبر الشبكة المباشرة...");
                    socket = server.accept();
                    socket.setTcpNoDelay(true);
                    socket.setSendBufferSize(4 * 1024 * 1024);
                    socket.setReceiveBufferSize(4 * 1024 * 1024);
                    activeSocket = socket;
                    serveReceiverConnection(socket, mine, sessionId);
                } catch (Exception e) {
                    hideTransferProgress();
                    setStatus("فشل الاستقبال المباشر: " + e.getMessage());
                } finally {
                    receiving = false;
                    if (server != null) { try { server.close(); } catch (Exception ignored) {} }
                    closeSocketQuietly(socket);
                    if (localReservation != null) { try { localReservation.close(); } catch (Exception ignored) {} localReservation = null; }
                    releaseLocks();
                }
            }
        }).start();
    }

    /** تشغيل نقطة اتصال محلية (LOHS) بنطاق 5GHz عند توفره. يعيد SSID/كلمة المرور في ssidPass. */
    private boolean startLocalHotspot(final String[] ssidPass) {
        final CountDownLatch latch = new CountDownLatch(1);
        final boolean[] failed = new boolean[]{false};
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return false;
            // الواجهة العامة الوحيدة المتاحة في SDK: startLocalOnlyHotspot(callback, handler)
            // النظام يختار النطاق (5GHz غالباً على الأجهزة الحديثة عند التوفر).
            wm.startLocalOnlyHotspot(new WifiManager.LocalOnlyHotspotCallback() {
                @Override public void onStarted(WifiManager.LocalOnlyHotspotReservation reservation) {
                    localReservation = reservation;
                    try {
                        android.net.wifi.WifiConfiguration wc = reservation.getWifiConfiguration();
                        ssidPass[0] = stripQuotes(wc.SSID);
                        ssidPass[1] = stripQuotes(wc.preSharedKey);
                    } catch (Exception ignored) {}
                    latch.countDown();
                }
                @Override public void onFailed(int reason) {
                    failed[0] = true;
                    android.util.Log.e("FVTransfer", "LOHS onFailed reason=" + reason);
                    latch.countDown();
                }
            }, new android.os.Handler(android.os.Looper.getMainLooper()));
            latch.await(30, TimeUnit.SECONDS);
            return !failed[0] && localReservation != null && ssidPass[0] != null;
        } catch (Exception e) {
            return false;
        }
    }

    private static String randomPass(int len) {
        String chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
        StringBuilder sb = new StringBuilder();
        java.security.SecureRandom r = new java.security.SecureRandom();
        for (int i = 0; i < len; i++) sb.append(chars.charAt(r.nextInt(chars.length())));
        return sb.toString();
    }

    private static String stripQuotes(String s) {
        return s != null && s.startsWith("\"") && s.endsWith("\"") ? s.substring(1, s.length() - 1) : s;
    }

    private void connectDirect(final String ssid, final String pass, final String ip, final int port,
                               final byte[] sessionId, final byte[] pub) {
        if (Build.VERSION.SDK_INT < 29) {
            Toast.makeText(this, "الاتصال المباشر البرمجي يحتاج Android 10 أو أحدث — فعّل نقطة الاتصال يدوياً ثم استخدم الاتصال اليدوي", Toast.LENGTH_LONG).show();
            return;
        }
        if (!hasDirectPermission()) {
            pendingDirectSsid = ssid;
            pendingDirectPass = pass;
            pendingDirectIp = ip;
            pendingDirectPort = port;
            pendingDirectSessionId = sessionId;
            pendingDirectPub = pub;
            requestDirectPermission();
            return;
        }
        doConnectDirect(ssid, pass, ip, port, sessionId, pub);
    }

    private void doConnectDirect(final String ssid, final String pass, final String ip, final int port,
                                 final byte[] sessionId, final byte[] pub) {
        opControl.reset();
        acquireLocks();
        setStatus("جارٍ الانضمام للشبكة المباشرة...");
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            WifiNetworkSpecifier spec = new WifiNetworkSpecifier.Builder()
                    .setSsid(ssid)
                    .setWpa2Passphrase(pass)
                    .build();
            NetworkRequest request = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .setNetworkSpecifier(spec)
                    .build();
            cm.requestNetwork(request, new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) {
                    boundNetwork = network;
                    try {
                        ConnectivityManager cm2 = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                        if (cm2 != null) cm2.bindProcessToNetwork(network);
                    } catch (Exception ignored) {}
                    connectToReceiver(ip, port, sessionId, pub);
                }
                @Override public void onUnavailable() {
                    setStatus("فشل الانضمام لشبكة النقل المباشر");
                    releaseLocks();
                }
            }, 60000);
        } catch (Exception e) {
            setStatus("فشل الاتصال المباشر: " + e.getMessage());
            releaseLocks();
        }
    }

    private boolean hasDirectPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            return checkSelfPermission(android.Manifest.permission.NEARBY_WIFI_DEVICES)
                    == android.content.pm.PackageManager.PERMISSION_GRANTED;
        }
        return checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION)
                == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    private void requestDirectPermission() {
        String perm = Build.VERSION.SDK_INT >= 33
                ? android.Manifest.permission.NEARBY_WIFI_DEVICES
                : android.Manifest.permission.ACCESS_FINE_LOCATION;
        requestPermissions(new String[]{perm}, 2102);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != 2102) return;
        boolean granted = grantResults.length > 0 && grantResults[0] == android.content.pm.PackageManager.PERMISSION_GRANTED;
        if (pendingDirectReceive) {
            pendingDirectReceive = false;
            if (granted) startReceiveDirect();
            else Toast.makeText(this, "إذن الاقتراب/الموقع مطلوب للاتصال المباشر", Toast.LENGTH_LONG).show();
            return;
        }
        if (pendingDirectSsid != null) {
            String ssid = pendingDirectSsid, pass = pendingDirectPass, ip = pendingDirectIp;
            int port = pendingDirectPort;
            byte[] sid = pendingDirectSessionId, pub = pendingDirectPub;
            pendingDirectSsid = null; pendingDirectPass = null; pendingDirectIp = null;
            pendingDirectPort = -1; pendingDirectSessionId = null; pendingDirectPub = null;
            if (granted) doConnectDirect(ssid, pass, ip, port, sid, pub);
            else Toast.makeText(this, "إذن الاقتراب/الموقع مطلوب للاتصال المباشر", Toast.LENGTH_LONG).show();
        }
    }

    private int decideCollisionPolicy(final ArrayList<TransferProtocol.TransferEntry> entries) throws IOException {
        int collisions = 0;
        if (receiveSink != null) {
            for (TransferProtocol.TransferEntry e : entries) {
                if (!e.isFolder && receiveSink.existsByPath(e.path)) collisions++;
            }
        }
        if (collisions == 0) return 0;
        final int count = collisions;
        final int[] choice = new int[]{-1};
        final CountDownLatch latch = new CountDownLatch(1);
        runOnUiThread(new Runnable() {
            @Override public void run() {
                new AlertDialog.Builder(TransferActivity.this)
                        .setTitle("ملفات موجودة في الوجهة")
                        .setMessage("وجدنا " + count + " ملفاً بنفس أسماء ملفات النقل في مجلد الحفظ. ماذا تريد؟")
                        .setPositiveButton("تخطّي الموجود واستئناف الناقص", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { choice[0] = 0; latch.countDown(); }
                        })
                        .setNeutralButton("استبدال الموجود", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { choice[0] = 1; latch.countDown(); }
                        })
                        .setNegativeButton("إلغاء", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { choice[0] = -1; latch.countDown(); }
                        })
                        .setCancelable(false)
                        .show();
            }
        });
        try {
            if (!latch.await(10, TimeUnit.MINUTES)) throw new IOException("انتهت مهلة اختيار معالجة التصادم");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("تم إلغاء العملية بواسطة المستخدم");
        }
        if (choice[0] < 0) throw new IOException("تم إلغاء العملية بواسطة المستخدم");
        return choice[0];
    }

    private boolean confirmSas(final String code) {
        final boolean[] ok = new boolean[]{false};
        final CountDownLatch latch = new CountDownLatch(1);
        runOnUiThread(new Runnable() {
            @Override public void run() {
                new AlertDialog.Builder(TransferActivity.this)
                        .setTitle("رمز التحقق")
                        .setMessage("قارن الرمز التالي بالرمز الظاهر على الجهاز الآخر:\n\n" + code + "\n\nتطابقهما يعني أن الاتصال آمن وبالجهاز الصحيح.")
                        .setPositiveButton("مطابق — بدء النقل", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { ok[0] = true; latch.countDown(); }
                        })
                        .setNegativeButton("غير مطابق — إيقاف", new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface d, int w) { ok[0] = false; latch.countDown(); }
                        })
                        .setCancelable(false)
                        .show();
            }
        });
        try {
            if (!latch.await(3, TimeUnit.MINUTES)) return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        return ok[0];
    }

    private void showQrDialog(String payload, String ip, int port) {
        ImageView iv = new ImageView(this);
        try {
            BitMatrix matrix = new QRCodeWriter().encode(payload, BarcodeFormat.QR_CODE, 512, 512);
            Bitmap bmp = Bitmap.createBitmap(512, 512, Bitmap.Config.ARGB_8888);
            for (int y = 0; y < 512; y++) {
                for (int x = 0; x < 512; x++) {
                    bmp.setPixel(x, y, matrix.get(x, y) ? Color.BLACK : Color.WHITE);
                }
            }
            iv.setImageBitmap(bmp);
        } catch (Exception e) {
            iv.setImageBitmap(null);
        }
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(40, 24, 40, 8);
        box.addView(iv);
        TextView code = new TextView(this);
        code.setText("أو أدخل يدوياً: " + ip + ":" + port);
        code.setTextSize(16);
        code.setGravity(Gravity.CENTER);
        box.addView(code);
        new AlertDialog.Builder(this)
                .setTitle("امسح الرمز من جهاز المُرسِل")
                .setView(box)
                .setNegativeButton("إلغاء الاستقبال", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        opControl.cancel();
                        if (serverSocket != null) { try { serverSocket.close(); } catch (Exception ignored) {} }
                        if (localReservation != null) { try { localReservation.close(); } catch (Exception ignored) {} localReservation = null; }
                    }
                })
                .setCancelable(false)
                .show();
    }

    // ---------- تقدم + أقفال ----------

    private long progressStartMs = 0;
    private long lastServiceNotifyMs = 0;

    private TransferProtocol.ProgressListener progressListener() {
        return new TransferProtocol.ProgressListener() {
            @Override
            public void onProgress(final long done, final long total, final String file,
                                   final int completedFiles, final int totalFiles) {
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (progressDialog == null) return;
                        if (total > 0) {
                            progressDialog.setIndeterminate(false);
                            int pct = (int) Math.min(100, done * 100 / total);
                            progressDialog.setProgress(pct);
                            StringBuilder sb = new StringBuilder();
                            sb.append(pct).append("% • ").append(formatSize(done)).append(" من ").append(formatSize(total));
                            sb.append("\n").append(completedFiles).append(" من ").append(totalFiles).append(" ملف");
                            long elapsed = System.currentTimeMillis() - progressStartMs;
                            if (elapsed > 300 && done > 0) {
                                double bps = (double) done * 1000.0 / elapsed;
                                sb.append("\n").append(formatSpeed(bps)).append("/ثانية");
                                if (bps > 0 && total > done) sb.append(" • تبقّى ").append(formatDuration((long) ((total - done) / bps)));
                            }
                            if (file != null) sb.append("\n").append(file);
                            progressDialog.setMessage(sb.toString());
                            long nowSvc = System.currentTimeMillis();
                            if (nowSvc - lastServiceNotifyMs > 1000) {
                                lastServiceNotifyMs = nowSvc;
                                TransferService.setProgress(sb.toString());
                            }
                        }
                    }
                });
            }
        };
    }

    private static String formatSpeed(double bps) {
        if (bps < 1024) return ((long) bps) + " بايت";
        if (bps < 1024 * 1024) return String.format(java.util.Locale.US, "%.1f كيلوبايت", bps / 1024.0);
        return String.format(java.util.Locale.US, "%.1f ميجابايت", bps / 1048576.0);
    }

    private static String formatDuration(long sec) {
        if (sec < 60) return sec + " ثانية";
        long min = sec / 60;
        if (min < 60) return min + " دقيقة";
        return (min / 60) + " ساعة و" + (min % 60) + " دقيقة";
    }

    private void showTransferProgress(String title) {
        progressStartMs = System.currentTimeMillis();
        runOnUiThread(new Runnable() {
            @Override public void run() {
                hideTransferProgress();
                ProgressDialog d = new ProgressDialog(TransferActivity.this);
                d.setTitle(title);
                d.setMessage("جارٍ التجهيز...");
                d.setProgressStyle(ProgressDialog.STYLE_HORIZONTAL);
                d.setIndeterminate(true);
                d.setMax(100);
                d.setProgress(0);
                d.setCancelable(false);
                d.setButton(DialogInterface.BUTTON_NEGATIVE, "إلغاء العملية",
                        new DialogInterface.OnClickListener() {
                            @Override public void onClick(DialogInterface dialog, int which) {
                                cancelActiveTransfer();
                            }
                        });
                d.setButton(DialogInterface.BUTTON_NEUTRAL, "إيقاف مؤقت", (DialogInterface.OnClickListener) null);
                d.setOnShowListener(new DialogInterface.OnShowListener() {
                    @Override public void onShow(DialogInterface dialog) {
                        android.widget.Button pauseBtn = ((AlertDialog) dialog).getButton(AlertDialog.BUTTON_NEUTRAL);
                        if (pauseBtn != null) {
                            pauseBtn.setOnClickListener(new View.OnClickListener() {
                                @Override public void onClick(View v) {
                                    boolean nowPaused = !opControl.isPaused();
                                    opControl.setPaused(nowPaused);
                                    pauseBtn.setText(nowPaused ? "استئناف" : "إيقاف مؤقت");
                                }
                            });
                        }
                    }
                });
                d.show();
                progressDialog = d;
            }
        });
    }

    private void hideTransferProgress() {
        runOnUiThread(new Runnable() {
            @Override public void run() {
                if (progressDialog != null) {
                    try { progressDialog.dismiss(); } catch (Exception ignored) {}
                    progressDialog = null;
                }
            }
        });
    }

    private void cancelActiveTransfer() {
        opControl.cancel();
        closeSocketQuietly(activeSocket);
        if (serverSocket != null) { try { serverSocket.close(); } catch (Exception ignored) {} }
    }

    private void acquireLocks() {
        // إبقاء الشاشة مضيئة وتشغيل خدمة أمامية حتى لا يجمّد النظام العملية
        // عند نوم الشاشة — النقل يستمر حتى يلغيه المستخدم بنفسه.
        try { getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON); } catch (Exception ignored) {}
        TransferService.stopHook = new Runnable() {
            @Override public void run() { cancelActiveTransfer(); }
        };
        TransferService.start(this, "نقل مباشر بين جهازين", "جارٍ تجهيز الاتصال...");
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "FolderVault:Transfer");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire(6 * 60 * 60 * 1000L);
            }
        } catch (Exception ignored) {}
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                int mode = android.os.Build.VERSION.SDK_INT >= 29
                        ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                        : WifiManager.WIFI_MODE_FULL;
                wifiLock = wm.createWifiLock(mode, "FolderVault:Transfer");
                wifiLock.setReferenceCounted(false);
                wifiLock.acquire();
            }
        } catch (Exception ignored) {}
    }

    private void releaseLocks() {
        try { getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON); } catch (Exception ignored) {}
        TransferService.stopHook = null;
        TransferService.stop(this);
        try { if (wakeLock != null && wakeLock.isHeld()) wakeLock.release(); } catch (Exception ignored) {}
        try { if (wifiLock != null && wifiLock.isHeld()) wifiLock.release(); } catch (Exception ignored) {}
        wakeLock = null;
        wifiLock = null;
    }

    private void closeSocketQuietly(Socket s) {
        if (s != null) {
            try { s.close(); } catch (Exception ignored) {}
        }
        if (activeSocket == s) activeSocket = null;
    }

    private String findLocalIp() {
        // استبعاد عناوين الشبكة الافتراضية (الراوتر) حتى نلتقط عنوان نقطة الاتصال نفسها
        java.util.HashSet<String> activeIps = new java.util.HashSet<String>();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    android.net.LinkProperties lp = cm.getLinkProperties(active);
                    if (lp != null) {
                        for (android.net.LinkAddress la : lp.getLinkAddresses()) {
                            activeIps.add(la.getAddress().getHostAddress());
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
        String best = null;
        int bestScore = -1;
        try {
            Enumeration<NetworkInterface> ifs = NetworkInterface.getNetworkInterfaces();
            while (ifs.hasMoreElements()) {
                NetworkInterface ni = ifs.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                String name = ni.getName().toLowerCase(java.util.Locale.US);
                int score = 1;
                if (name.contains("swlan") || name.contains("ap") || name.contains("p2p")) score = 4;
                else if (name.contains("wlan")) score = 2;
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress ia = addrs.nextElement();
                    if (!(ia instanceof Inet4Address) || ia.isLoopbackAddress()) continue;
                    String host = ia.getHostAddress();
                    if (host == null || activeIps.contains(host)) continue;
                    int s2 = score;
                    if (host.startsWith("192.168.43.") || host.startsWith("192.168.49.")
                            || host.startsWith("192.168.4.") || host.startsWith("172.20.10.")) s2 += 2;
                    if (s2 > bestScore) {
                        best = host;
                        bestScore = s2;
                    }
                }
            }
        } catch (Exception ignored) {}
        if (best != null) {
            android.util.Log.i("FVTransfer", "chosenIp=" + best);
            return best;
        }
        try {
            Enumeration<NetworkInterface> ifs2 = NetworkInterface.getNetworkInterfaces();
            while (ifs2.hasMoreElements()) {
                NetworkInterface ni = ifs2.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress ia = addrs.nextElement();
                    if (ia instanceof Inet4Address && !ia.isLoopbackAddress()) return ia.getHostAddress();
                }
            }
        } catch (Exception ignored) {}
        return "127.0.0.1";
    }

    @Override
    protected void onDestroy() {
        opControl.cancel();
        if (serverSocket != null) { try { serverSocket.close(); } catch (Exception ignored) {} }
        closeSocketQuietly(activeSocket);
        releaseLocks();
        super.onDestroy();
    }

    // ---------- وجهة SAF للمستقبِل مع حالة الاستئناف ----------

    private final class SafSink implements TransferProtocol.Sink {
        private final Uri treeUri;
        private int policy = 0;
        private ArrayList<TransferProtocol.TransferEntry> entries;
        private final HashMap<Integer, String> completed = new HashMap<Integer, String>();
        private final HashMap<Integer, Uri> tempUris = new HashMap<Integer, Uri>();
        private final HashMap<Integer, File> tempFiles = new HashMap<Integer, File>();
        private final File directRoot;
        private final HashSet<Integer> skipped = new HashSet<Integer>();
        private final HashMap<String, Uri> dirCache = new HashMap<String, Uri>();
        private final HashMap<String, HashMap<String, Uri>> childrenCache = new HashMap<String, HashMap<String, Uri>>();
        private File stateFile;

        SafSink(Uri treeUri) {
            this.treeUri = treeUri;
            File resolved = null;
            if (Build.VERSION.SDK_INT >= 30 && Environment.isExternalStorageManager()) {
                try {
                    String id = DocumentsContract.getTreeDocumentId(treeUri);
                    int colon = id.indexOf(':');
                    if (colon >= 0) {
                        String vol = id.substring(0, colon);
                        String rel = id.substring(colon + 1);
                        File base = "primary".equals(vol)
                                ? Environment.getExternalStorageDirectory()
                                : new File("/storage/" + vol);
                        File cand = rel.isEmpty() ? base : new File(base, rel);
                        if (cand.isDirectory()) resolved = cand;
                    }
                } catch (Exception ignored) {}
            }
            directRoot = resolved;
        }

        private String manifestKey(ArrayList<TransferProtocol.TransferEntry> es) {
            StringBuilder sb = new StringBuilder();
            for (TransferProtocol.TransferEntry e : es) sb.append(e.path).append(':').append(e.size).append(';');
            try {
                byte[] h = MessageDigest.getInstance("SHA-256").digest(sb.toString().getBytes(StandardCharsets.UTF_8));
                StringBuilder hex = new StringBuilder();
                for (int i = 0; i < 8; i++) hex.append(String.format("%02x", h[i]));
                return hex.toString();
            } catch (Exception e) {
                return "state";
            }
        }

        @Override
        public void beginSession(ArrayList<TransferProtocol.TransferEntry> es, int policySkipOrOverwrite) throws IOException {
            entries = es;
            policy = policySkipOrOverwrite;
            dirCache.clear();
            childrenCache.clear();
            completed.clear();
            File dir = new File(getFilesDir(), "transfer-state");
            dir.mkdirs();
            stateFile = new File(dir, manifestKey(es) + ".txt");
            if (stateFile.exists()) {
                try {
                    for (String line : java.nio.file.Files.readAllLines(stateFile.toPath(), StandardCharsets.UTF_8)) {
                        String[] parts = line.split("\\|", 3);
                        if (parts.length == 3) {
                            try { completed.put(Integer.parseInt(parts[0]), parts[1]); } catch (Exception ignored) {}
                        }
                    }
                } catch (IOException ignored) {}
            }
            for (TransferProtocol.TransferEntry e : es) {
                if (e.isFolder) ensureFolder(e.path);
            }
        }

        private void saveState() {
            if (stateFile == null) return;
            try {
                StringBuilder sb = new StringBuilder();
                for (java.util.Map.Entry<Integer, String> en : completed.entrySet()) {
                    TransferProtocol.TransferEntry e = entries.get(en.getKey());
                    sb.append(en.getKey()).append('|').append(en.getValue()).append('|')
                            .append(e == null ? "" : e.path.replace("|", "_")).append("\n");
                }
                File tmp = new File(stateFile.getParentFile(), stateFile.getName() + ".tmp");
                try (FileOutputStream o = new FileOutputStream(tmp)) {
                    o.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                }
                if (stateFile.exists()) stateFile.delete();
                tmp.renameTo(stateFile);
            } catch (Exception ignored) {}
        }

        private HashMap<String, Uri> childrenOf(String parentDocId) {
            HashMap<String, Uri> names = childrenCache.get(parentDocId);
            if (names != null) return names;
            names = new HashMap<String, Uri>();
            Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
            Cursor c = null;
            try {
                c = getContentResolver().query(childrenUri,
                        new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                                DocumentsContract.Document.COLUMN_MIME_TYPE},
                        null, null, null);
                if (c != null) {
                    while (c.moveToNext()) {
                        String docId = c.getString(0);
                        String childName = c.getString(1);
                        if (docId != null && childName != null) {
                            names.put(childName, DocumentsContract.buildDocumentUriUsingTree(treeUri, docId));
                        }
                    }
                }
            } catch (Exception ignored) {
            } finally {
                if (c != null) { try { c.close(); } catch (Exception ignored) {} }
            }
            childrenCache.put(parentDocId, names);
            return names;
        }

        private Uri findChild(String parentDocId, String name) {
            return childrenOf(parentDocId).get(name);
        }

        private Uri findOrCreateDir(String parentDocId, String dirName) throws IOException {
            String key = parentDocId + "\n" + dirName;
            Uri cached = dirCache.get(key);
            if (cached != null) return cached;
            Uri existing = findChild(parentDocId, dirName);
            if (existing != null) { dirCache.put(key, existing); return existing; }
            Uri parentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId);
            Uri created = DocumentsContract.createDocument(getContentResolver(), parentUri,
                    DocumentsContract.Document.MIME_TYPE_DIR, dirName);
            if (created != null) {
                dirCache.put(key, created);
                childrenOf(parentDocId).put(dirName, created);
            }
            return created;
        }

        private void ensureFolder(String relativePath) throws IOException {
            if (relativePath == null || relativePath.isEmpty()) return;
            if (directRoot != null) {
                File d = new File(directRoot, relativePath);
                if (!d.exists() && !d.mkdirs()) throw new IOException("فشل إنشاء مجلد الوجهة: " + relativePath);
                return;
            }
            String parentDocId = DocumentsContract.getTreeDocumentId(treeUri);
            for (String part : relativePath.split("/")) {
                if (part.isEmpty()) continue;
                Uri dir = findOrCreateDir(parentDocId, part);
                if (dir == null) throw new IOException("فشل إنشاء مجلد الوجهة: " + relativePath);
                parentDocId = DocumentsContract.getDocumentId(dir);
            }
        }

        private Uri ensureParentUri(String relativePath) throws IOException {
            int slash = relativePath.lastIndexOf('/');
            if (slash < 0) {
                return DocumentsContract.buildDocumentUriUsingTree(treeUri, DocumentsContract.getTreeDocumentId(treeUri));
            }
            ensureFolder(relativePath.substring(0, slash));
            String parentDocId = DocumentsContract.getTreeDocumentId(treeUri);
            for (String part : relativePath.substring(0, slash).split("/")) {
                if (part.isEmpty()) continue;
                Uri dir = dirCache.get(parentDocId + "\n" + part);
                if (dir == null) dir = findChild(parentDocId, part);
                if (dir == null) throw new IOException("فشل الوصول لمجلد الوجهة: " + relativePath);
                parentDocId = DocumentsContract.getDocumentId(dir);
            }
            return DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId);
        }

        private String parentDocIdOf(String relativePath) {
            int slash = relativePath.lastIndexOf('/');
            if (slash < 0) return DocumentsContract.getTreeDocumentId(treeUri);
            String parentDocId = DocumentsContract.getTreeDocumentId(treeUri);
            for (String part : relativePath.substring(0, slash).split("/")) {
                if (part.isEmpty()) continue;
                Uri dir = dirCache.get(parentDocId + "\n" + part);
                if (dir == null) dir = findChild(parentDocId, part);
                if (dir == null) return null;
                parentDocId = DocumentsContract.getDocumentId(dir);
            }
            return parentDocId;
        }

        boolean existsByPath(String relativePath) {
            if (directRoot != null) return new File(directRoot, relativePath).exists();
            try {
                int slash = relativePath.lastIndexOf('/');
                String parentDocId = parentDocIdOf(relativePath);
                if (parentDocId == null) return false;
                String name = slash < 0 ? relativePath : relativePath.substring(slash + 1);
                return findChild(parentDocId, name) != null;
            } catch (Exception e) {
                return false;
            }
        }

        @Override
        public boolean isCompleted(int index) {
            if (!completed.containsKey(index) || entries == null || index >= entries.size()) return false;
            return existsFinal(index, entries.get(index));
        }

        @Override
        public boolean existsFinal(int index, TransferProtocol.TransferEntry e) {
            return existsByPath(e.path);
        }

        @Override
        public OutputStream beginFile(int index, TransferProtocol.TransferEntry e, boolean skipExisting, long resumeOffset) throws IOException {
            if (skipExisting) {
                skipped.add(index);
                return new OutputStream() {
                    @Override public void write(int b) {}
                    @Override public void write(byte[] b, int off, int len) {}
                };
            }
            if (directRoot != null) {
                File finDirect = new File(directRoot, e.path);
                File parent = finDirect.getParentFile();
                if (parent != null) parent.mkdirs();
                File tmpDirect = new File(parent, ".fvpart-" + index);
                boolean append = resumeOffset > 0 && tmpDirect.isFile() && tmpDirect.length() == resumeOffset;
                if (!append && tmpDirect.exists()) tmpDirect.delete();
                tempFiles.put(index, tmpDirect);
                return new java.io.BufferedOutputStream(new FileOutputStream(tmpDirect, append), 1024 * 1024);
            }
            Uri parentUri = ensureParentUri(e.path);
            String parentDocId = DocumentsContract.getDocumentId(parentUri);
            String tempName = ".fvpart-" + index;
            Uri tempUri = null;
            String mode = "w";
            if (resumeOffset > 0) {
                tempUri = findChild(parentDocId, tempName);
                if (tempUri != null) mode = "wa"; // إلحاق بالجزء السابق
            }
            if (tempUri == null) {
                Uri oldTemp = findChild(parentDocId, tempName);
                if (oldTemp != null) {
                    try { getContentResolver().delete(oldTemp, null, null); } catch (Exception ignored) {}
                    childrenOf(parentDocId).remove(tempName);
                }
                tempUri = DocumentsContract.createDocument(getContentResolver(), parentUri,
                        "application/octet-stream", tempName);
                if (tempUri == null) throw new IOException("فشل إنشاء ملف مؤقت للوجهة: " + e.path);
                childrenOf(parentDocId).put(tempName, tempUri);
            }
            tempUris.put(index, tempUri);
            OutputStream o = getContentResolver().openOutputStream(tempUri, mode);
            if (o == null) throw new IOException("لا يمكن فتح مخرج الكتابة: " + e.path);
            return o;
        }

        @Override
        public long partialLength(int index, TransferProtocol.TransferEntry e) {
            try {
                if (directRoot != null) {
                    File finDirect = new File(directRoot, e.path);
                    File parent = finDirect.getParentFile();
                    if (parent == null) return 0;
                    File tmp = new File(parent, ".fvpart-" + index);
                    return tmp.isFile() ? tmp.length() : 0;
                }
                String parentDocId = parentDocIdOf(e.path);
                if (parentDocId == null) return 0;
                Uri tempUri = findChild(parentDocId, ".fvpart-" + index);
                if (tempUri == null) return 0;
                Cursor c = null;
                try {
                    c = getContentResolver().query(tempUri,
                            new String[]{OpenableColumns.SIZE}, null, null, null);
                    if (c != null && c.moveToFirst()) return c.getLong(0);
                } finally {
                    if (c != null) { try { c.close(); } catch (Exception ignored) {} }
                }
            } catch (Exception ignored) {}
            return 0;
        }

        @Override
        public void hashPrefix(int index, TransferProtocol.TransferEntry e, java.security.MessageDigest md) throws IOException {
            InputStream in = null;
            try {
                if (directRoot != null) {
                    File finDirect = new File(directRoot, e.path);
                    File parent = finDirect.getParentFile();
                    if (parent == null) return;
                    in = new java.io.BufferedInputStream(new FileInputStream(new File(parent, ".fvpart-" + index)), 1024 * 1024);
                } else {
                    String parentDocId = parentDocIdOf(e.path);
                    if (parentDocId == null) return;
                    Uri tempUri = findChild(parentDocId, ".fvpart-" + index);
                    if (tempUri == null) return;
                    in = getContentResolver().openInputStream(tempUri);
                    if (in == null) return;
                    in = new java.io.BufferedInputStream(in, 1024 * 1024);
                }
                byte[] buf = new byte[1024 * 1024];
                int n;
                while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            } finally {
                if (in != null) { try { in.close(); } catch (Exception ignored) {} }
            }
        }

        public void finishFile(int index, TransferProtocol.TransferEntry e, byte[] sha256) throws IOException {
            String shaHex = hex(sha256);
            if (skipped.contains(index)) {
                completed.put(index, shaHex);
                saveState();
                return;
            }
            if (directRoot != null) {
                File tmpDirect = tempFiles.remove(index);
                if (tmpDirect == null) throw new IOException("ملف مؤقت مفقود: " + e.path);
                File finDirect = new File(directRoot, e.path);
                if (finDirect.exists()) {
                    if (policy == 1) {
                        finDirect.delete();
                    } else {
                        tmpDirect.delete();
                        skipped.add(index);
                        completed.put(index, shaHex);
                        saveState();
                        return;
                    }
                }
                if (finDirect.getParentFile() != null) finDirect.getParentFile().mkdirs();
                if (!tmpDirect.renameTo(finDirect)) {
                    java.nio.file.Files.move(tmpDirect.toPath(), finDirect.toPath(),
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                }
                completed.put(index, shaHex);
                saveState();
                return;
            }
            Uri tempUri = tempUris.remove(index);
            if (tempUri == null) throw new IOException("ملف مؤقت مفقود: " + e.path);
            String parentDocId = parentDocIdOf(e.path);
            if (parentDocId == null) throw new IOException("فشل الوصول لمجلد الوجهة: " + e.path);
            String finalName = e.path.substring(e.path.lastIndexOf('/') + 1);
            Uri existing = findChild(parentDocId, finalName);
            if (existing != null) {
                if (policy == 1) {
                    try { getContentResolver().delete(existing, null, null); } catch (Exception ignored) {}
                    childrenOf(parentDocId).remove(finalName);
                } else {
                    // ظهر ملف أثناء النقل: عامله كتخطٍّ ولا تكتب فوقه صمتاً
                    try { getContentResolver().delete(tempUri, null, null); } catch (Exception ignored) {}
                    childrenOf(parentDocId).remove(".fvpart-" + index);
                    skipped.add(index);
                    completed.put(index, shaHex);
                    saveState();
                    return;
                }
            }
            Uri renamed = DocumentsContract.renameDocument(getContentResolver(), tempUri, finalName);
            Uri finalUri = renamed != null ? renamed : tempUri;
            childrenOf(parentDocId).remove(".fvpart-" + index);
            childrenOf(parentDocId).put(finalName, finalUri);
            completed.put(index, shaHex);
            saveState();
        }

        @Override
        public void abortFile(int index, TransferProtocol.TransferEntry e) {
            if (skipped.contains(index)) return;
            File tmpDirect = tempFiles.remove(index);
            if (tmpDirect != null) { tmpDirect.delete(); return; }
            Uri tempUri = tempUris.remove(index);
            if (tempUri != null) {
                try { getContentResolver().delete(tempUri, null, null); } catch (Exception ignored) {}
                String parentDocId = parentDocIdOf(e.path);
                if (parentDocId != null) childrenOf(parentDocId).remove(".fvpart-" + index);
            }
        }
    }

    private static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
