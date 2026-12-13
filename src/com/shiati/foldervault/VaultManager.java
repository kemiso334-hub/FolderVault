package com.shiati.foldervault;

import android.app.Activity;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.AsyncTask;
import android.os.Environment;
import android.provider.DocumentsContract;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;

/**
 * مدير عمليات النسخة الاحتياطية والاستعادة.
 * ينسّق بين منتقي ملفات Android (SAF) وكاتب وقارئ تنسيق .fvault.
 */
public class VaultManager {

    private static final String TAG = "VaultManager";
    public static final int REQUEST_PICK_FOLDER = 1001;
    public static final int REQUEST_CREATE_VAULT = 1002;
    public static final int REQUEST_OPEN_VAULT = 1003;
    public static final int REQUEST_PICK_RESTORE_ROOT = 1004;

    public final Activity activity;
    private final ContentResolver resolver;

    // ذاكرة تخزين مجلدات SAF أثناء الاستعادة: تجنب إعادة مسح أبناء كل مجلد
    // لكل ملف (كانت تكلّف استعلاماً كاملاً لكل مكوّن مسار في كل ملف)
    private final java.util.HashMap<String, Uri> dirUriCache = new java.util.HashMap<String, Uri>();

    // كشف التصادمات عند الاستعادة: ذاكرة أبناء كل مجلد وجهة (اسم -> Uri)
    private final java.util.HashMap<String, java.util.HashMap<String, Uri>> childrenCache =
            new java.util.HashMap<String, java.util.HashMap<String, Uri>>();

    public enum CollisionPolicy { SKIP_EXISTING, OVERWRITE }
    public CollisionPolicy collisionPolicy = CollisionPolicy.SKIP_EXISTING;
    public int restoreCreatedCount = 0;
    public int restoreSkippedCount = 0;
    public int restoreOverwrittenCount = 0;

    // كلمة مرور النسخة المشفرة الحالية (v3)؛ تُوضع من الواجهة قبل العملية وتُمسح بعدها
    private char[] vaultPassword = null;

    public void setVaultPassword(char[] password) {
        clearVaultPassword();
        if (password != null && password.length > 0) {
            vaultPassword = java.util.Arrays.copyOf(password, password.length);
        }
    }

    public void clearVaultPassword() {
        if (vaultPassword != null) {
            java.util.Arrays.fill(vaultPassword, '\0');
            vaultPassword = null;
        }
    }

    /** قراءة رقم إصدار النسخة من الترويسة (لأي صيغة) دون تحقق كامل. -1 عند الفشل. */
    public int peekVaultVersion(Uri uri) {
        InputStream in = null;
        try {
            in = resolver.openInputStream(uri);
            if (in == null) return -1;
            byte[] head = new byte[8];
            int n = 0;
            while (n < 8) { int r = in.read(head, n, 8 - n); if (r < 0) break; n += r; }
            if (n < 8) return -1;
            if (head[0] != 'F' || head[1] != 'V' || head[2] != 'L' || head[3] != 'T') return -2;
            return java.nio.ByteBuffer.wrap(head).getInt(4);
        } catch (Exception e) {
            return -1;
        } finally {
            if (in != null) { try { in.close(); } catch (IOException ignored) {} }
        }
    }

    /** إيجاد ابن موجود بالاسم تحت مجلد (باستخدام ذاكرة الأبناء) أو null. */
    private Uri findExistingChild(Uri treeUri, String parentDocId, String name) {
        java.util.HashMap<String, Uri> names = childrenCache.get(parentDocId);
        if (names == null) {
            names = new java.util.HashMap<String, Uri>();
            Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
            Cursor c = null;
            try {
                c = resolver.query(childrenUri,
                        new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                                DocumentsContract.Document.COLUMN_DISPLAY_NAME},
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
        }
        return names.get(name);
    }

    /** عدد الملفات المختارة التي توجد أصلاً في وجهة الاستعادة (لتنبيه المستخدم). */
    public int countExistingCollisions(Uri treeUri, ArrayList<VaultEntry> entries,
                                       java.util.HashSet<Integer> selectedPositions) {
        childrenCache.clear();
        int collisions = 0;
        try {
            String rootId = DocumentsContract.getTreeDocumentId(treeUri);
            for (Integer posObj : selectedPositions) {
                int pos = posObj;
                if (pos < 0 || pos >= entries.size()) continue;
                VaultEntry e = entries.get(pos);
                if (e.isFolder) continue;
                String parentDocId = rootId;
                boolean ok = true;
                String parentPath = e.getParentPath();
                if (parentPath != null && !parentPath.isEmpty()) {
                    for (String part : parentPath.split("/")) {
                        if (part.isEmpty()) continue;
                        Uri child = findExistingChild(treeUri, parentDocId, part);
                        if (child == null) { ok = false; break; }
                        parentDocId = DocumentsContract.getDocumentId(child);
                    }
                }
                if (ok && findExistingChild(treeUri, parentDocId, e.getName()) != null) {
                    collisions++;
                }
            }
        } catch (Exception ignored) {}
        return collisions;
    }

    /** حلّ (وإنشاء عند الحاجة) مجلد الأب لملف داخل شجرة SAF. */
    private Uri ensureParentDocumentUri(Uri treeUri, String relativePath) throws IOException {
        String[] parts = relativePath.split("/");
        String parentDocId = DocumentsContract.getTreeDocumentId(treeUri);
        for (int i = 0; i < parts.length - 1; i++) {
            if (parts[i].isEmpty()) continue;
            Uri dir = findOrCreateDirectory(treeUri, parentDocId, parts[i]);
            if (dir == null) return null;
            parentDocId = DocumentsContract.getDocumentId(dir);
        }
        return DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId);
    }

    // حالة النسخة الحالية التي تُبنى
    public ArrayList<VaultEntry> selectedEntries = new ArrayList<VaultEntry>();
    public ArrayList<Uri> selectedFolderUris = new ArrayList<Uri>(); // tree URIs للمجلدات المختارة

    // تحكم مركزي بالإيقاف المؤقت/الإلغاء لكل العمليات (نسخ، تحقق، فهرسة، استعادة، مسح)
    public final com.shiati.foldervault.transfer.OperationControl opControl =
            new com.shiati.foldervault.transfer.OperationControl();

    public void cancelCurrentOperation() {
        opControl.cancel();
    }

    public void resetCancellation() {
        opControl.reset();
    }

    public boolean isCancelled() {
        return opControl.isCancelled();
    }

    private void checkCancelled() {
        opControl.checkpoint();
    }

    public VaultManager(Activity activity) {
        this.activity = activity;
        this.resolver = activity.getContentResolver();
    }

    // ==================== اختيار المجلدات للنسخ ====================

    /** فتح منتقي مجلد لإضافة مجلد جديد للنسخة. */
    public void pickFolderForBackup() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addCategory(Intent.CATEGORY_DEFAULT);
        activity.startActivityForResult(intent, REQUEST_PICK_FOLDER);
    }

    /** معالجة نتيجة اختيار مجلد وإضافته للقائمة مع فهرسة ملفاته. */
    public void onFolderPicked(Uri treeUri) {
        if (treeUri == null) return;
        // الاحتفاز الدائم بإذن الوصول للشجرة
        int flags = Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION;
        resolver.takePersistableUriPermission(treeUri, flags);
        selectedFolderUris.add(treeUri);

        // فهرسة محتويات المجلد في خلفية
        new ScanTreeTask().execute(treeUri);
    }

    /** إزالة مجلد من القائمة حسب المؤشر. */
    public void removeFolder(int index) {
        if (index < 0 || index >= selectedFolderUris.size()) return;
        selectedFolderUris.remove(index);
        rebuildEntries();
    }

    /** إعادة بناء قائمة entrées من جميع tree URIs المختارة (بلا قراءة محتوى الملفات، فقط العناوين والأحجام). */
    public void rebuildEntries() {
        selectedEntries.clear();
        for (Uri treeUri : selectedFolderUris) {
            try {
                scanTreeUriToEntries(treeUri, DocumentsContract.getTreeDocumentId(treeUri), "", selectedEntries);
            } catch (Exception e) {
                Log.w(TAG, "فشل إعادة فهرسة: " + treeUri, e);
            }
        }
    }

    private void scanTreeUriToEntries(Uri treeUri, String docId, String relativePath,
                                      ArrayList<VaultEntry> out) throws IOException {
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId);
        Cursor c = null;
        try {
            c = resolver.query(childrenUri,
                    new String[]{
                            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                            DocumentsContract.Document.COLUMN_MIME_TYPE,
                            DocumentsContract.Document.COLUMN_SIZE,
                            DocumentsContract.Document.COLUMN_LAST_MODIFIED
                    },
                    null, null, null);
            if (c == null) return;
            while (c.moveToNext()) {
                checkCancelled();
                String childDocId = c.getString(0);
                String displayName = c.getString(1);
                String mimeType = c.getString(2);
                long size = c.getLong(3);
                long modified = c.getLong(4);
                String childRel = relativePath.isEmpty() ? displayName : relativePath + "/" + displayName;

                if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mimeType)) {
                    out.add(new VaultEntry(true, childRel, 0, null, modified));
                    scanTreeUriToEntries(treeUri, childDocId, childRel, out);
                } else {
                    // sourceUri للقراءة لاحقًا عند الكتابة
                    Uri documentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, childDocId);
                    out.add(new VaultEntry(false, childRel, size, null, modified, documentUri));
                }
            }
        } finally {
            if (c != null) c.close();
        }
    }

    /** حساب SHA-256 لكل إدخال ملف في خلفية (يُستدعى قبل كتابة النسخة). */
    public void computeHashes(ArrayList<VaultEntry> entries, HashProgressListener listener) {
        new HashTask(entries, listener).execute();
    }

    // ==================== إنشاء النسخة الاحتياطية ====================

    /** فتح منتقي لإنشاء ملف .fvault في موقع يختاره المستخدم (USB, SD card,memory, cloud...). */
    public void pickCreateVaultLocation() {
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/x-fvault");
        intent.putExtra(Intent.EXTRA_TITLE, "backup-" + System.currentTimeMillis() + ".fvault");
        activity.startActivityForResult(intent, REQUEST_CREATE_VAULT);
    }

    /** التحقق من صلاحية جميع sourceUri قبل بدء النسخ. */
    public void validateSourceUris(ArrayList<VaultEntry> entries) throws IOException {
        for (VaultEntry e : entries) {
            if (e.isFolder) continue;
            if (e.sourceUri == null) {
                throw new IOException("ملف بدون URI مصدر: " + e.relativePath);
            }
            // محاولة فتح التدفق للتحقق من الصلاحية
            InputStream testIn = null;
            try {
                testIn = resolver.openInputStream(e.sourceUri);
                if (testIn == null) {
                    throw new IOException("لا يمكن قراءة الملف: " + e.relativePath);
                }
            } finally {
                if (testIn != null) {
                    try { testIn.close(); } catch (IOException ignored) {}
                }
            }
        }
    }

    /** كتابة النسخة الاحتياطية إلى مخرج SAF بالتدفق. يُستدعى من خلفية. */
    public void writeVaultToUri(Uri outputUri, VaultWriter.ProgressListener listener)
            throws IOException {
        // تغليف المستمع للتحقق من الإلغاء
        VaultWriter.ProgressListener cancelListener = new VaultWriter.ProgressListener() {
            @Override
            public void onProgress(long doneBytes, long totalBytes, String currentFile) {
                checkCancelled();
                if (listener != null) {
                    listener.onProgress(doneBytes, totalBytes, currentFile);
                }
            }
        };

        OutputStream out = null;
        try {
            out = resolver.openOutputStream(outputUri, "w");
            if (out == null) {
                throw new IOException("لا يمكن فتح مخرج الكتابة لـ " + outputUri);
            }
            // (حُذف فحص validateSourceUris المسبق: كان يفتح ويغلق كل ملف مرة
            // إضافية قبل نسخه؛ الكاتب يفشل فوراً عند أي ملف غير مقروء ويحذف
            // النسخة الجزئية، فلا حاجة لتمرير فتح/إغلاق كامل قبل البدء)
            checkCancelled();

            // البصمات تُحسب أثناء الكتابة نفسها (v2/v3): لا قراءة مسبقة مزدوجة.
            checkCancelled();
            VaultWriter.VaultStats stats = VaultWriter.writeVault(resolver, out, selectedEntries, cancelListener, vaultPassword);
            stats.vaultSize = getOutputSize(outputUri);
        } catch (IOException e) {
            // حذف النسخة الجزئية: ملف .fvault غير مكتمل لا يُترك في الوجهة حتى لا يبدو صالحاً
            try { resolver.delete(outputUri, null, null); } catch (Exception ignored) {}
            throw e;
        } finally {
            if (out != null) {
                try { out.close(); } catch (IOException ignored) {}
            }
        }
    }

    private long getOutputSize(Uri uri) {
        try {
            Cursor c = resolver.query(uri, new String[]{android.provider.OpenableColumns.SIZE}, null, null, null);
            if (c != null && c.moveToFirst()) {
                long s = c.getLong(0);
                c.close();
                return s;
            }
            if (c != null) c.close();
        } catch (Exception ignored) {}
        return 0;
    }

    // ==================== فتح وتحقق من نسخة ====================

    /** فتح منتقي لاختيار ملف .fvault للتحقق أو الاستعادة. */
    public void pickOpenVault() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*"); // 모든 파일, يتم تصفية الامتداد في الكود
        activity.startActivityForResult(intent, REQUEST_OPEN_VAULT);
    }

    /** التحقق من نسخة موجودة في Uri بدون استخراج (المتطلب 9). يُستدعى من خلفية. */
    public VaultReader.VaultInfo verifyVaultUri(Uri vaultUri, VaultReader.ProgressListener listener)
            throws IOException {
        // تغليف المستمع للتحقق من الإلغاء
        VaultReader.ProgressListener cancelListener = new VaultReader.ProgressListener() {
            @Override
            public void onProgress(long doneBytes, long totalBytes, String currentFile) {
                checkCancelled();
                if (listener != null) {
                    listener.onProgress(doneBytes, totalBytes, currentFile);
                }
            }
        };

        InputStream in = null;
        try {
            in = resolver.openInputStream(vaultUri);
            if (in == null) {
                VaultReader.VaultInfo info = new VaultReader.VaultInfo();
                info.errorMessage = "لا يمكن فتح الملف";
                return info;
            }
            checkCancelled();
            return VaultReader.readAndVerify(in, cancelListener, vaultPassword);
        } finally {
            if (in != null) {
                try { in.close(); } catch (IOException ignored) {}
            }
        }
    }

    /** فهرسة سريعة لنسخة موجودة (بدون تحقق محتوى) لعرضها واختيار ملفاتها قبل الاستعادة. */
    public VaultReader.VaultInfo readIndexUri(Uri vaultUri, VaultReader.ProgressListener listener)
            throws IOException {
        VaultReader.ProgressListener cancelListener = new VaultReader.ProgressListener() {
            @Override
            public void onProgress(long doneBytes, long totalBytes, String currentFile) {
                checkCancelled();
                if (listener != null) {
                    listener.onProgress(doneBytes, totalBytes, currentFile);
                }
            }
        };
        InputStream in = null;
        try {
            in = resolver.openInputStream(vaultUri);
            if (in == null) {
                VaultReader.VaultInfo info = new VaultReader.VaultInfo();
                info.errorMessage = "لا يمكن فتح الملف";
                return info;
            }
            checkCancelled();
            return VaultReader.readIndex(in, cancelListener);
        } finally {
            if (in != null) {
                try { in.close(); } catch (IOException ignored) {}
            }
        }
    }

    // ==================== الاستعادة ====================

    /** فتح منتقي لاختيار جذر الاستعادة (المجلد الذي ستُستعاد الملفات فيه). */
    public void pickRestoreRoot() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addCategory(Intent.CATEGORY_DEFAULT);
        activity.startActivityForResult(intent, REQUEST_PICK_RESTORE_ROOT);
    }

    /** استعادة ملفات مختارة إلى جذر SAF بالتدفق مع التحقق من SHA-256. */
    public void restoreSelectedToUri(Uri restoreRootUri,
                                     ArrayList<Integer> selectedFileIndices,
                                     VaultReader.ProgressListener listener,
                                     RestoreCallback callback) {
        new RestoreTask(restoreRootUri, selectedFileIndices, listener, callback).execute();
    }

    // ==================== مساعدة التجزئة ====================

    private static byte[] computeSha256(Uri uri) throws IOException {
        InputStream in = null;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[64 * 1024];
            in = /* resolver.openInputStream(uri) */ null;
            // يتم استدعاء هذه الدالة مع resolver في inner class
            throw new IOException("استخدم computeSha256(resolver, uri)");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم", e);
        } finally {
            if (in != null) {
                try { in.close(); } catch (IOException ignored) {}
            }
        }
    }

    static byte[] computeSha256(ContentResolver resolver, Uri uri) throws IOException {
        return computeSha256(resolver, uri, null);
    }

    static byte[] computeSha256(ContentResolver resolver, Uri uri, VaultManager manager) throws IOException {
        InputStream in = null;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            InputStream rawIn = resolver.openInputStream(uri);
            if (rawIn == null) throw new IOException("لا يمكن فتح: " + uri);
            in = new java.io.BufferedInputStream(rawIn, 1024 * 1024);
            byte[] buffer = new byte[1024 * 1024];
            int n;
            while ((n = in.read(buffer)) > 0) {
                if (manager != null) manager.checkCancelled();
                md.update(buffer, 0, n);
            }
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 غير مدعوم", e);
        } finally {
            if (in != null) {
                try { in.close(); } catch (IOException ignored) {}
            }
        }
    }

    // ==================== المهام في الخلفية (AsyncTask) ====================

    private class ScanTreeTask extends AsyncTask<Uri, Void, ArrayList<VaultEntry>> {
        @Override
        protected ArrayList<VaultEntry> doInBackground(Uri... params) {
            Uri treeUri = params[0];
            ArrayList<VaultEntry> entries = new ArrayList<VaultEntry>();
            try {
                String docId = DocumentsContract.getTreeDocumentId(treeUri);
                scanTreeUriToEntries(treeUri, docId, "", entries);
            } catch (Exception e) {
                Log.e(TAG, "فشل فحص الشجرة", e);
            }
            return entries;
        }
        @Override
        protected void onPostExecute(ArrayList<VaultEntry> result) {
            selectedEntries.addAll(result);
            // إشعار الواجهة عبر 콜백 إذا وُجد
            if (entriesChangedListener != null) entriesChangedListener.onEntriesChanged(selectedEntries);
        }
    }

    private class HashTask extends AsyncTask<Void, Void, Void> {
        private final ArrayList<VaultEntry> entries;
        private final HashProgressListener listener;
        HashTask(ArrayList<VaultEntry> entries, HashProgressListener listener) {
            this.entries = entries; this.listener = listener;
        }
        @Override
        protected Void doInBackground(Void... params) {
            int i = 0;
            for (VaultEntry e : entries) {
                checkCancelled();
                if (e.isFolder) continue;
                if (e.sourceUri != null && e.sha256 == null) {
                    try {
                        e.sha256 = computeSha256(resolver, e.sourceUri, VaultManager.this);
                    } catch (IOException ex) {
                        Log.w(TAG, "فشل تجزئة: " + e.relativePath, ex);
                    }
                }
                checkCancelled();
                if (listener != null) listener.onHashProgress(++i, entries.size());
            }
            return null;
        }
    }

    private class RestoreTask extends AsyncTask<Void, Integer, Boolean> {
        private final Uri restoreRootUri;
        private final ArrayList<Integer> selectedFileIndices;
        private final VaultReader.ProgressListener readerListener;
        private final RestoreCallback callback;
        private String errorMessage;

        RestoreTask(Uri restoreRootUri, ArrayList<Integer> selectedFileIndices,
                    VaultReader.ProgressListener readerListener, RestoreCallback callback) {
            this.restoreRootUri = restoreRootUri;
            this.selectedFileIndices = selectedFileIndices;
            this.readerListener = readerListener;
            this.callback = callback;
        }

        @Override
        protected Boolean doInBackground(Void... params) {
            try {
                // 1. فتح تدفق النسخة والتحقق الأولي
                InputStream vaultIn = resolver.openInputStream(/* vaultUri */ null);
                // نحتاج إلى vaultUri. هذا التصميم يحتاج إلى مراجعة.
                // see restoreVaultByUri() أدناه.
                throw new IOException("استخدم restoreVaultByUri");
            } catch (Exception e) {
                errorMessage = e.getMessage();
                return false;
            }
        }
        @Override
        protected void onPostExecute(Boolean success) {
            if (callback != null) callback.onRestoreFinished(success, errorMessage);
        }
    }

    // دالة استعادة كاملة بتمريرة واحدة (بدون إعادة تحقق كاملة: النسخة جُهّزت قائمتها بعد تحقق مسبق)
    public void restoreVaultByUri(Uri vaultUri, Uri restoreRootUri,
                                  ArrayList<VaultEntry> entries,
                                  ArrayList<Integer> selectedFileIndices,
                                  VaultReader.ProgressListener listener,
                                  RestoreCallback callback) {
        java.util.HashSet<Integer> selected = new java.util.HashSet<Integer>(selectedFileIndices);
        new FullRestoreTask(vaultUri, restoreRootUri, entries, selected, listener, callback).execute();
    }

    private class FullRestoreTask extends AsyncTask<Void, Void, Boolean> {
        private final Uri vaultUri;
        private final Uri restoreRootUri;
        private final ArrayList<VaultEntry> entries;
        private final java.util.HashSet<Integer> selectedPositions;
        private final VaultReader.ProgressListener listener;
        private final RestoreCallback callback;
        private String errorMessage;
        private final java.util.HashMap<String, Uri> createdUris = new java.util.HashMap<String, Uri>();

        FullRestoreTask(Uri vaultUri, Uri restoreRootUri,
                        ArrayList<VaultEntry> entries,
                        java.util.HashSet<Integer> selectedPositions,
                        VaultReader.ProgressListener listener, RestoreCallback callback) {
            this.vaultUri = vaultUri;
            this.restoreRootUri = restoreRootUri;
            this.entries = entries;
            this.selectedPositions = selectedPositions;
            this.listener = listener;
            this.callback = callback;
        }

        @Override
        protected Boolean doInBackground(Void... params) {
            dirUriCache.clear();
            childrenCache.clear();
            restoreCreatedCount = 0;
            restoreSkippedCount = 0;
            restoreOverwrittenCount = 0;
            InputStream vaultIn = null;
            try {
                // تمريرة واحدة: فتح النسخة مرة واحدة واستعادة كل الملفات المختارة أثناء المرور
                vaultIn = resolver.openInputStream(vaultUri);
                if (vaultIn == null) {
                    errorMessage = "لا يمكن فتح النسخة";
                    return false;
                }

                final java.util.HashSet<String> skippedPaths = new java.util.HashSet<String>();
                VaultReader.OutputFactory factory = new VaultReader.OutputFactory() {
                    private final OutputStream DISCARD_SINK = new OutputStream() {
                        @Override public void write(int b) {}
                        @Override public void write(byte[] b, int off, int len) {}
                    };
                    @Override
                    public OutputStream openOutput(VaultEntry entry) throws IOException {
                        checkCancelled();
                        Uri parentDocUri = ensureParentDocumentUri(restoreRootUri, entry.relativePath);
                        if (parentDocUri == null) {
                            throw new IOException("فشل إنشاء مجلدات الوجهة: " + entry.relativePath);
                        }
                        String parentDocId = DocumentsContract.getDocumentId(parentDocUri);
                        String fileName = entry.getName();
                        Uri existing = findExistingChild(restoreRootUri, parentDocId, fileName);
                        if (existing != null) {
                            if (collisionPolicy == CollisionPolicy.SKIP_EXISTING) {
                                restoreSkippedCount++;
                                skippedPaths.add(entry.relativePath);
                                return DISCARD_SINK;
                            }
                            // OVERWRITE: حذف الموجود أولاً حتى لا ينشئ SAF نسخة "(1)"
                            restoreOverwrittenCount++;
                            try { resolver.delete(existing, null, null); } catch (Exception ignored) {}
                            java.util.HashMap<String, Uri> names = childrenCache.get(parentDocId);
                            if (names != null) names.remove(fileName);
                        }
                        Uri fileUri = null;
                        try {
                            fileUri = DocumentsContract.createDocument(resolver, parentDocUri,
                                    "application/octet-stream", fileName);
                        } catch (Exception ex) {
                            throw new IOException("فشل إنشاء ملف الوجهة: " + entry.relativePath, ex);
                        }
                        if (fileUri == null) {
                            throw new IOException("فشل إنشاء ملف الوجهة: " + entry.relativePath);
                        }
                        createdUris.put(entry.relativePath, fileUri);
                        java.util.HashMap<String, Uri> names = childrenCache.get(parentDocId);
                        if (names != null) names.put(fileName, fileUri);
                        restoreCreatedCount++;
                        OutputStream o = resolver.openOutputStream(fileUri, "w");
                        if (o == null) {
                            throw new IOException("لا يمكن فتح مخرج الكتابة: " + entry.relativePath);
                        }
                        return o;
                    }
                    @Override
                    public void discard(VaultEntry entry) {
                        // لا تحذف ملفاً موجوداً مسبقاً تم تخطيه عمداً
                        if (skippedPaths.contains(entry.relativePath)) return;
                        Uri u = createdUris.remove(entry.relativePath);
                        if (u != null) {
                            try { resolver.delete(u, null, null); } catch (Exception ignored) {}
                        }
                    }
                };

                // إعادة إنشاء المجلدات أولاً (بما فيها الفارغة) حتى تكتمل الشجرة كما كانت
                for (VaultEntry e : entries) {
                    checkCancelled();
                    if (e.isFolder) ensureFolderInTree(restoreRootUri, e.relativePath);
                }

                // استخدام ProgressListener مخصص للتحقق من الإلغاء أثناء الاستعادة
                VaultReader.ProgressListener cancelListener = new VaultReader.ProgressListener() {
                    @Override
                    public void onProgress(long doneBytes, long totalBytes, String currentFile) {
                        checkCancelled();
                        if (listener != null) {
                            listener.onProgress(doneBytes, totalBytes, currentFile);
                        }
                    }
                };

                VaultReader.restoreSelected(vaultIn, entries, selectedPositions, factory, cancelListener, vaultPassword);
                errorMessage = buildRestoreSummary(null);
                return true;
            } catch (Exception e) {
                errorMessage = buildRestoreSummary(e.getMessage());
                Log.e(TAG, "فشل الاستعادة", e);
                // استعادة جزئية مع رسائل واضحة بدل "فشل" كلي مضلل
                return restoreCreatedCount > 0 || restoreSkippedCount > 0;
            } finally {
                if (vaultIn != null) {
                    try { vaultIn.close(); } catch (IOException ignored) {}
                }
            }
        }

        private String buildRestoreSummary(String failureReason) {
            StringBuilder sb = new StringBuilder();
            sb.append("تمت استعادة ").append(restoreCreatedCount).append(" ملف");
            if (restoreOverwrittenCount > 0) sb.append("، واستُبدل ").append(restoreOverwrittenCount);
            if (restoreSkippedCount > 0) sb.append("، وتُخطّي ").append(restoreSkippedCount).append(" موجود مسبقاً");
            if (failureReason != null && !failureReason.isEmpty()) {
                if (failureReason.contains("تم إلغاء")) {
                    sb.append(" (تم إلغاء العملية)");
                    return sb.toString();
                }
                sb.append(" — مع ملاحظات: ").append(failureReason);
            }
            return sb.toString();
        }

        @Override
        protected void onPostExecute(Boolean success) {
            if (callback != null) callback.onRestoreFinished(success, errorMessage);
        }
    }

    /**
     * إنشاء ملف (أو ملفات ضمن مجلدات وسطى) في شجرة SAF حسب المسار النسبي.
     * ينشئ المجلدات الوسيطة باستخدام DocumentsContract.createDocument مع mimeType directory.
     */
    private Uri createDocumentInTree(Uri treeUri, String relativePath, String mimeType) throws IOException {
        String[] parts = relativePath.split("/");
        String parentDocId = DocumentsContract.getTreeDocumentId(treeUri);

        for (int i = 0; i < parts.length - 1; i++) {
            String dirName = parts[i];
            // محاولة العثور على المجلد أو إنشاؤه (treeUri ثابت لأغراض بناء URIs، وparentDocId يتتبع المستوى الحالي)
            Uri childDoc = findOrCreateDirectory(treeUri, parentDocId, dirName);
            if (childDoc == null) return null;
            parentDocId = DocumentsContract.getDocumentId(childDoc);
        }

        String fileName = parts[parts.length - 1];
        Uri parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, parentDocId);
        try {
            return DocumentsContract.createDocument(resolver, parentDocUri, mimeType, fileName);
        } catch (Exception e) {
            Log.e(TAG, "فشل إنشاء ملف: " + fileName, e);
            return null;
        }
    }

    /** إنشاء (أو التأكد من وجود) سلسلة مجلدات في شجرة SAF حسب مسار نسبي. */
    private void ensureFolderInTree(Uri treeUri, String relativePath) throws IOException {
        if (relativePath == null || relativePath.isEmpty()) return;
        String parentDocId = DocumentsContract.getTreeDocumentId(treeUri);
        for (String part : relativePath.split("/")) {
            if (part.isEmpty()) continue;
            Uri dir = findOrCreateDirectory(treeUri, parentDocId, part);
            if (dir == null) {
                throw new IOException("فشل إنشاء مجلد الوجهة: " + relativePath);
            }
            parentDocId = DocumentsContract.getDocumentId(dir);
        }
    }

    private Uri findOrCreateDirectory(Uri parentTreeUri, String parentDocId, String dirName) throws IOException {
        String cacheKey = parentDocId + "\n" + dirName;
        Uri cached = dirUriCache.get(cacheKey);
        if (cached != null) return cached;
        // البحث عن مجلد موجود بنفس الاسم
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(parentTreeUri, parentDocId);
        Cursor c = null;
        try {
            c = resolver.query(childrenUri,
                    new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_DISPLAY_NAME},
                    null, null, null);
            if (c != null) {
                while (c.moveToNext()) {
                    String mime = c.getString(1);
                    String name = c.getString(2);
                    if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime) && dirName.equals(name)) {
                        String docId = c.getString(0);
                        Uri found = DocumentsContract.buildDocumentUriUsingTree(parentTreeUri, docId);
                        dirUriCache.put(cacheKey, found);
                        return found;
                    }
                }
                c.close();
                c = null;
            }
        } finally {
            if (c != null) c.close();
        }
        // إنشاء مجلد جديد تحت parentDocId الحالي
        try {
            Uri parentDocUri = DocumentsContract.buildDocumentUriUsingTree(parentTreeUri, parentDocId);
            Uri created = DocumentsContract.createDocument(resolver, parentDocUri, DocumentsContract.Document.MIME_TYPE_DIR, dirName);
            if (created != null) dirUriCache.put(cacheKey, created);
            return created;
        } catch (Exception e) {
            Log.w(TAG, "فشل إنشاء مجلد: " + dirName, e);
            return null;
        }
    }

    // ==================== 콜백ات ====================

    public interface HashProgressListener {
        void onHashProgress(int current, int total);
    }

    public interface EntriesChangedListener {
        void onEntriesChanged(ArrayList<VaultEntry> entries);
    }
    public EntriesChangedListener entriesChangedListener;

    public interface RestoreCallback {
        void onRestoreFinished(boolean success, String errorMessage);
    }
}
