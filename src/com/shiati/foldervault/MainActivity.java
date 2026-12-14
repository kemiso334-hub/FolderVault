package com.shiati.foldervault;

import android.app.Activity;
import android.app.ProgressDialog;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.content.Intent;
import android.net.Uri;
import android.os.AsyncTask;
import android.os.Bundle;
import android.text.format.Formatter;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Locale;

/**
 * واجهة تطبيق FolderVault الرئيسية.
 * تدعم: اختيار مجلدات متعددة للنسخ، إنشاء نسخة .fvault، التحقق من نسخة، استعادة كاملة أو جزئية.
 */
public class MainActivity extends Activity {

    // حالات الشاشة
    private static final int MODE_MAIN = 0;
    private static final int MODE_BACKUP_SELECT = 1;
    private static final int MODE_RESTORE_PICK = 2;
    private static final int MODE_RESTORE_SELECT = 3;
    private static final int MODE_VERIFY_PICK = 4;

    private int currentMode = MODE_MAIN;

    // مكونات واجهة
    private LinearLayout root;
    private ScrollView scroll;
    private LinearLayout content;

    // مدير العمليات
    private VaultManager vaultManager;

    // حالة الاستعادة
    private Uri restoreVaultUri;
    private VaultReader.VaultInfo restoreInfo;
    private ArrayList<Integer> selectedRestoreIndices = new ArrayList<Integer>();

    // حوار التقدم
    private ProgressDialog progressDialog;
    // زمن بداية العملية الحالية لحساب السرعة والوقت المتبقي
    private long progressOpStartMs = 0;

    /** رسالة تقدّم حقيقية: اسم الملف + نسبة + منجز/كلي + سرعة + وقت متبقي تقريبي. */
    private String formatProgress(long doneBytes, long totalBytes, String currentFile) {
        StringBuilder sb = new StringBuilder();
        if (currentFile != null && currentFile.length() > 0) {
            sb.append(currentFile).append("\n");
        }
        if (totalBytes > 0) {
            long pct = (doneBytes * 100L) / totalBytes;
            if (pct < 0) pct = 0;
            if (pct > 100) pct = 100;
            sb.append(pct).append("% • ").append(formatSize(doneBytes))
              .append(" من ").append(formatSize(totalBytes));
            long elapsedMs = System.currentTimeMillis() - progressOpStartMs;
            if (elapsedMs > 300 && doneBytes > 0) {
                double speedBps = (double) doneBytes * 1000.0 / (double) elapsedMs;
                long remainingBytes = totalBytes - doneBytes;
                sb.append("\n").append(formatSpeed(speedBps)).append("/ثانية");
                if (remainingBytes > 0 && speedBps > 0) {
                    long etaSec = (long) (remainingBytes / speedBps);
                    sb.append(" • تبقّى ").append(formatDuration(etaSec));
                }
            }
        } else {
            sb.append(formatSize(doneBytes));
        }
        return sb.toString();
    }

    private String formatSpeed(double bps) {
        if (bps < 1024) return ((long) bps) + " بايت";
        if (bps < 1024 * 1024) return String.format(Locale.getDefault(), "%.1f كيلوبايت", bps / 1024.0);
        return String.format(Locale.getDefault(), "%.1f ميجابايت", bps / (1024.0 * 1024.0));
    }

    private String formatDuration(long sec) {
        if (sec < 60) return sec + " ثانية";
        long min = sec / 60;
        if (min < 60) return min + " دقيقة";
        return (min / 60) + " ساعة";
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        vaultManager = new VaultManager(this);
        vaultManager.entriesChangedListener = new VaultManager.EntriesChangedListener() {
            @Override
            public void onEntriesChanged(final ArrayList<VaultEntry> entries) {
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        showBackupSelectScreen();
                    }
                });
            }
        };
        buildUI();
        showMainScreen();
    }

    private void buildUI() {
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0xFFF3F8F4);
        root.setPadding(dp(16), dp(16), dp(16), dp(16));

        scroll = new ScrollView(this);
        scroll.setFillViewport(true);

        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);

        scroll.addView(content);
        root.addView(scroll);

        setContentView(root);
    }

    private void clearContent() {
        content.removeAllViews();
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private GradientDrawable roundedBg(int fill, int stroke, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setCornerRadius(dp(radiusDp));
        d.setColor(fill);
        if (stroke != 0) d.setStroke(dp(1), stroke);
        return d;
    }

    private GradientDrawable cardBg() {
        return roundedBg(0xFFFFFFFF, 0xFFD8EADD, 14);
    }

    private RippleDrawable primaryButtonBg() {
        return new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF),
                roundedBg(0xFF0B6B44, 0, 16), null);
    }

    private TextView titleView(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(24);
        tv.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        tv.setTextColor(0xFF0B6B44);
        tv.setPadding(0, 0, 0, 16);
        tv.setGravity(Gravity.CENTER);
        tv.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return tv;
    }

    private Button button(String text, final View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextSize(16);
        b.setAllCaps(false);
        b.setTextColor(0xFFFFFFFF);
        b.setBackground(primaryButtonBg());
        b.setPadding(dp(14), dp(12), dp(14), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(3), 0, dp(3));
        b.setLayoutParams(lp);
        b.setOnClickListener(listener);
        return b;
    }

    private void separator() {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 1));
        v.setBackgroundColor(0xFFD8EADD);
        content.addView(v);
    }

    // ==================== الشاشة الرئيسية ====================

    private void showMainScreen() {
        currentMode = MODE_MAIN;
        clearContent();

        TextView title = new TextView(this);
        title.setText("FolderVault");
        title.setTextSize(30);
        title.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        title.setTextColor(0xFF0B6B44);
        title.setPadding(0, 8, 0, 8);
        title.setGravity(Gravity.CENTER);
        content.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("نسخ احتياطي للمجلدات إلى ملف .fvault مستقل واستعادته في أي وقت وعلى أي جهاز");
        subtitle.setTextSize(14);
        subtitle.setTextColor(0xFF64796B);
        subtitle.setPadding(0, 0, 0, 24);
        subtitle.setGravity(Gravity.CENTER);
        content.addView(subtitle);

        content.addView(button("إنشاء نسخة احتياطية", new View.OnClickListener() {
            @Override public void onClick(View v) { startBackupFlow(); }
        }));
        content.addView(button("استعادة من نسخة احتياطية", new View.OnClickListener() {
            @Override public void onClick(View v) { startRestorePick(); }
        }));
        content.addView(button("تحقق من نسخة احتياطية", new View.OnClickListener() {
            @Override public void onClick(View v) { startVerifyPick(); }
        }));
        content.addView(button("النقل المباشر بين جهازين", new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new android.content.Intent(MainActivity.this,
                        com.shiati.foldervault.transfer.TransferActivity.class));
            }
        }));

        separator();

        TextView info = new TextView(this);
        info.setText("الملف الناتج يُحفظ بامتداد .fvault ويمكن نقله إلى فلاش USB أو بطاقة ذاكرة أو أي موقع آخر، ولا يتطلب الاتصال بالإنترنت لفتحه أو استعادته.");
        info.setTextSize(12);
        info.setPadding(0, 12, 0, 0);
        info.setGravity(Gravity.CENTER);
        content.addView(info);
    }

    // ==================== تدفق إنشاء النسخة الاحتياطية ====================

    private void startBackupFlow() {
        vaultManager.selectedFolderUris.clear();
        vaultManager.selectedEntries.clear();
        vaultManager.pickFolderForBackup();
    }

    private void showBackupSelectScreen() {
        currentMode = MODE_BACKUP_SELECT;
        clearContent();

        content.addView(titleView("اختر المجلدات للنسخ الاحتياطي"));

        TextView count = new TextView(this);
        count.setText("المجلدات المختارة: " + vaultManager.selectedFolderUris.size());
        count.setTextSize(16);
        count.setPadding(0, 0, 0, 8);
        content.addView(count);

        if (vaultManager.selectedEntries.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("لم يتم اختيار أي مجلدات بعد");
            empty.setTextSize(14);
            empty.setPadding(0, 4, 0, 12);
            content.addView(empty);
        } else {
            ListView list = new ListView(this);
            final ArrayList<String> items = new ArrayList<String>();
            for (VaultEntry e : vaultManager.selectedEntries) {
                items.add(e.toString());
            }
            ArrayAdapter<String> adapter = new ArrayAdapter<String>(this,
                    android.R.layout.simple_list_item_1, items);
            list.setAdapter(adapter);
            list.setBackground(cardBg());
            list.setDivider(new android.graphics.drawable.ColorDrawable(0xFFD8EADD));
            list.setDividerHeight(dp(1));
            list.setLayoutParams(new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 300));
            content.addView(list);
        }

        content.addView(button("إضافة مجلد", new View.OnClickListener() {
            @Override public void onClick(View v) { vaultManager.pickFolderForBackup(); }
        }));

        content.addView(button("إزالة المجلد الأخير", new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (vaultManager.selectedFolderUris.size() > 0) {
                    vaultManager.removeFolder(vaultManager.selectedFolderUris.size() - 1);
                }
            }
        }));

        separator();

        Button createBtn = button("إنشاء النسخة الاحتياطية (.fvault)", new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (vaultManager.selectedEntries.isEmpty()) {
                    Toast.makeText(MainActivity.this, "الرجاء اختيار مجلد واحد على الأقل", Toast.LENGTH_SHORT).show();
                    return;
                }
                showBackupPasswordDialog();
            }
        });
        createBtn.setEnabled(vaultManager.selectedEntries.size() > 0);
        content.addView(createBtn);

        content.addView(button("العودة", new View.OnClickListener() {
            @Override public void onClick(View v) { showMainScreen(); }
        }));
    }

    // ==================== تدفق التحقق من النسخة ====================

    private void startVerifyPick() {
        currentMode = MODE_VERIFY_PICK;
        vaultManager.pickOpenVault();
    }

    private void showVerifyResult(Uri vaultUri, VaultReader.VaultInfo info) {
        currentMode = MODE_VERIFY_PICK;
        clearContent();

        content.addView(titleView("نتيجة التحقق من النسخة"));

        TextView fileName = new TextView(this);
        fileName.setText("الملف: " + getLastPathSegment(vaultUri));
        fileName.setTextSize(14);
        fileName.setPadding(0, 0, 0, 12);
        content.addView(fileName);

        if (info.errorMessage != null) {
            TextView err = new TextView(this);
            err.setText("النتيجة: غير صالحة - " + info.errorMessage);
            err.setTextSize(16);
            err.setPadding(0, 0, 0, 12);
            err.setTextColor(0xFFC62828);
            content.addView(err);
        } else {
            TextView ok = new TextView(this);
            ok.setText("النتيجة: النسخة سليمة وصالحة للاستعادة");
            ok.setTextSize(16);
            ok.setPadding(0, 0, 0, 12);
            ok.setTextColor(0xFF0B6B44);
            content.addView(ok);

            TextView ver = new TextView(this);
            ver.setText("إصدار الصيغة: " + info.formatVersion);
            ver.setTextSize(14);
            ver.setPadding(0, 2, 0, 2);
            content.addView(ver);

            TextView date = new TextView(this);
            date.setText("تاريخ الإنشاء: " + formatDate(info.creationTime));
            date.setTextSize(14);
            date.setPadding(0, 2, 0, 2);
            content.addView(date);

            TextView folders = new TextView(this);
            folders.setText("عدد المجلدات: " + info.folderCount);
            folders.setTextSize(14);
            folders.setPadding(0, 2, 0, 2);
            content.addView(folders);

            TextView files = new TextView(this);
            files.setText("عدد الملفات: " + info.fileCount);
            files.setTextSize(14);
            files.setPadding(0, 2, 0, 2);
            content.addView(files);

            TextView size = new TextView(this);
            size.setText("الحجم الأصلي: " + formatSize(info.originalTotalSize));
            size.setTextSize(14);
            size.setPadding(0, 2, 0, 12);
            content.addView(size);
        }

        content.addView(button("اختر نسخة أخرى", new View.OnClickListener() {
            @Override public void onClick(View v) { vaultManager.pickOpenVault(); }
        }));
        content.addView(button("العودة للرئيسية", new View.OnClickListener() {
            @Override public void onClick(View v) { showMainScreen(); }
        }));
    }

    // ==================== تدفق الاستعادة ====================

    private void startRestorePick() {
        currentMode = MODE_RESTORE_PICK;
        vaultManager.pickOpenVault();
    }

    private void showRestoreSelectScreen(final Uri vaultUri, final VaultReader.VaultInfo info) {
        currentMode = MODE_RESTORE_SELECT;
        restoreVaultUri = vaultUri;
        restoreInfo = info;
        selectedRestoreIndices.clear();

        clearContent();

        content.addView(titleView("استعادة من نسخة احتياطية"));

        TextView infoText = new TextView(this);
        infoText.setText("إصدار: " + info.formatVersion + "  |  ملفات: " + info.fileCount +
                "  |  الحجم الأصلي: " + formatSize(info.originalTotalSize) +
                "  |  التاريخ: " + formatDate(info.creationTime));
        infoText.setTextSize(13);
        infoText.setPadding(0, 0, 0, 12);
        content.addView(infoText);

        final ListView list;
        if (info.entries.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("لا توجد ملفات في النسخة");
            empty.setTextSize(14);
            empty.setPadding(0, 0, 0, 12);
            content.addView(empty);
            list = null;
        } else {
            final boolean[] restoreCheckboxes = new boolean[info.entries.size()];
            list = new ListView(this);
            final ArrayList<String> items = new ArrayList<String>();
            for (int i = 0; i < info.entries.size(); i++) {
                VaultEntry e = info.entries.get(i);
                items.add((e.isFolder ? "📁 " : "📄 ") + e.relativePath +
                        (e.isFolder ? "" : " (" + formatSize(e.size) + ")"));
            }
            final ArrayAdapter<String> adapter = new ArrayAdapter<String>(this,
                    android.R.layout.simple_list_item_multiple_choice, items);
            list.setAdapter(adapter);
            list.setBackground(cardBg());
            list.setDivider(new android.graphics.drawable.ColorDrawable(0xFFD8EADD));
            list.setDividerHeight(dp(1));
            list.setChoiceMode(ListView.CHOICE_MODE_MULTIPLE);
            list.setLayoutParams(new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 400));
            list.setOnItemClickListener(new android.widget.AdapterView.OnItemClickListener() {
                @Override
                public void onItemClick(android.widget.AdapterView<?> parent, View view, int position, long id) {
                    boolean checked = list.isItemChecked(position);
                    restoreCheckboxes[position] = checked;
                    if (checked) {
                        if (!selectedRestoreIndices.contains(position)) {
                            selectedRestoreIndices.add(position);
                        }
                    } else {
                        selectedRestoreIndices.remove(Integer.valueOf(position));
                    }
                }
            });
            content.addView(list);

            TextView hint = new TextView(this);
            hint.setText("حدد الملفات أو المجلدات للاستعادة الجزئية، أو جميعها للاستعادة الكاملة.");
            hint.setTextSize(12);
            hint.setPadding(0, 4, 0, 8);
            content.addView(hint);
        }

        separator();

        content.addView(button("تحديد الكل / إلغاء التحديد", new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (list == null) return;
                boolean allChecked = selectedRestoreIndices.size() == info.entries.size();
                for (int i = 0; i < info.entries.size(); i++) {
                    if (allChecked) {
                        list.setItemChecked(i, false);
                        selectedRestoreIndices.remove(Integer.valueOf(i));
                    } else {
                        list.setItemChecked(i, true);
                        if (!selectedRestoreIndices.contains(i)) {
                            selectedRestoreIndices.add(i);
                        }
                    }
                }
            }
        }));

        // مسار سريع بخطوة واحدة: استعادة كل الملفات دون تحديد يدوي
        content.addView(button("استعادة الكل الآن", new View.OnClickListener() {
            @Override public void onClick(View v) {
                selectedRestoreIndices.clear();
                for (int i = 0; i < info.entries.size(); i++) {
                    if (!info.entries.get(i).isFolder) selectedRestoreIndices.add(i);
                }
                if (selectedRestoreIndices.isEmpty()) {
                    Toast.makeText(MainActivity.this, "لا توجد ملفات في النسخة", Toast.LENGTH_SHORT).show();
                    return;
                }
                vaultManager.pickRestoreRoot();
            }
        }));

        content.addView(button("استعادة المحدد فقط", new View.OnClickListener() {
            @Override public void onClick(View v) {
                if (selectedRestoreIndices.isEmpty()) {
                    Toast.makeText(MainActivity.this, "الرجاء اختيار ملف واحد على الأقل", Toast.LENGTH_SHORT).show();
                    return;
                }
                vaultManager.pickRestoreRoot();
            }
        }));

        content.addView(button("اختر نسخة أخرى", new View.OnClickListener() {
            @Override public void onClick(View v) { vaultManager.pickOpenVault(); }
        }));
        content.addView(button("العودة للرئيسية", new View.OnClickListener() {
            @Override public void onClick(View v) { showMainScreen(); }
        }));
    }

    // ==================== معالجة نتائج منتقي الملفات ====================

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (resultCode != Activity.RESULT_OK) {
            if (currentMode == MODE_BACKUP_SELECT) showBackupSelectScreen();
            else if (currentMode == MODE_RESTORE_PICK) showMainScreen();
            else if (currentMode == MODE_VERIFY_PICK) showMainScreen();
            return;
        }

        Uri uri = data != null ? data.getData() : null;

        switch (requestCode) {
            case VaultManager.REQUEST_PICK_FOLDER:
                if (uri != null) {
                    vaultManager.onFolderPicked(uri);
                }
                break;

            case VaultManager.REQUEST_CREATE_VAULT:
                if (uri != null) {
                    createBackupToUri(uri);
                }
                break;

            case VaultManager.REQUEST_OPEN_VAULT:
                if (uri != null) {
                    promptPasswordIfEncrypted(uri, new Runnable() {
                        @Override public void run() {
                            if (currentMode == MODE_VERIFY_PICK) {
                                verifyVault(uri);
                            } else if (currentMode == MODE_RESTORE_PICK) {
                                openVaultForRestore(uri);
                            }
                        }
                    });
                }
                break;

            case VaultManager.REQUEST_PICK_RESTORE_ROOT:
                if (uri != null) {
                    doRestore(uri);
                }
                break;
        }
    }

    /** حوار شريط تقدم أفقي حقيقي (نسبة مئوية) لكل العمليات. */
    private ProgressDialog showBarDialog(String title, String message) {
        ProgressDialog d = new ProgressDialog(this);
        d.setTitle(title);
        d.setMessage(message);
        d.setProgressStyle(ProgressDialog.STYLE_HORIZONTAL);
        d.setIndeterminate(true);
        d.setMax(100);
        d.setProgress(0);
        d.setCancelable(false);
        d.setButton(android.content.DialogInterface.BUTTON_NEGATIVE, "إلغاء العملية",
                new android.content.DialogInterface.OnClickListener() {
                    @Override public void onClick(android.content.DialogInterface dialog, int which) {
                        vaultManager.cancelCurrentOperation();
                    }
                });
        d.setButton(android.content.DialogInterface.BUTTON_NEUTRAL, "إيقاف مؤقت", (android.content.DialogInterface.OnClickListener) null);
        d.setOnShowListener(new android.content.DialogInterface.OnShowListener() {
            @Override public void onShow(android.content.DialogInterface dialog) {
                android.widget.Button pauseBtn =
                        ((android.app.AlertDialog) dialog).getButton(android.app.AlertDialog.BUTTON_NEUTRAL);
                if (pauseBtn != null) {
                    pauseBtn.setOnClickListener(new android.view.View.OnClickListener() {
                        @Override public void onClick(android.view.View v) {
                            boolean nowPaused = !vaultManager.opControl.isPaused();
                            vaultManager.opControl.setPaused(nowPaused);
                            pauseBtn.setText(nowPaused ? "استئناف" : "إيقاف مؤقت");
                        }
                    });
                }
            }
        });
        d.show();
        return d;
    }

    /** تحديث الشريط + الرسالة من البايتات المنفذة/الكلية. على خيط الواجهة. */
    private void setBarProgress(long doneBytes, long totalBytes, String currentFile) {
        if (progressDialog == null) return;
        if (totalBytes > 0) {
            progressDialog.setIndeterminate(false);
            long pct = (doneBytes * 100L) / totalBytes;
            if (pct < 0) pct = 0;
            if (pct > 100) pct = 100;
            progressDialog.setProgress((int) pct);
        }
        progressDialog.setMessage(formatProgress(doneBytes, totalBytes, currentFile));
    }

    // ==================== العمليات ====================

    private void createBackupToUri(final Uri outputUri) {
        progressOpStartMs = System.currentTimeMillis();
        progressDialog = showBarDialog("جاري الإعداد", "حساب بصمات الملفات...");
        new AsyncTask<Void, Void, Boolean>() {
            String error;
            @Override protected Boolean doInBackground(Void... params) {
                try {
                    vaultManager.writeVaultToUri(outputUri, new VaultWriter.ProgressListener() {
                        @Override
                        public void onProgress(final long doneBytes, final long totalBytes, final String currentFile) {
                            runOnUiThread(new Runnable() {
                                @Override public void run() {
                                    if (progressDialog != null)
                                        setBarProgress(doneBytes, totalBytes, currentFile);
                                }
                            });
                        }
                    });
                    return true;
                } catch (Exception e) {
                    error = e.getMessage();
                    return false;
                }
            }
            @Override protected void onPostExecute(Boolean success) {
                if (progressDialog != null) { progressDialog.dismiss(); progressDialog = null; }
                if (success) {
                    Toast.makeText(MainActivity.this, "تم إنشاء النسخة الاحتياطية بنجاح", Toast.LENGTH_LONG).show();
                    showMainScreen();
                } else {
                    Toast.makeText(MainActivity.this, "فشل إنشاء النسخة: " + error, Toast.LENGTH_LONG).show();
                    showBackupSelectScreen();
                }
            }
        }.execute();
    }

    private void verifyVault(final Uri vaultUri) {
        progressOpStartMs = System.currentTimeMillis();
        progressDialog = showBarDialog("جاري التحقق", "قراءة وفحص النسخة...");
        new AsyncTask<Void, Void, VaultReader.VaultInfo>() {
            String error;
            @Override protected VaultReader.VaultInfo doInBackground(Void... params) {
                try {
                    return vaultManager.verifyVaultUri(vaultUri, new VaultReader.ProgressListener() {
                        @Override
                        public void onProgress(final long doneBytes, final long totalBytes, final String currentFile) {
                            runOnUiThread(new Runnable() {
                                @Override public void run() {
                                    if (progressDialog != null)
                                        setBarProgress(doneBytes, totalBytes, currentFile);
                                }
                            });
                        }
                    });
                } catch (Exception e) {
                    error = e.getMessage();
                    return null;
                }
            }
            @Override protected void onPostExecute(VaultReader.VaultInfo info) {
                if (progressDialog != null) { progressDialog.dismiss(); progressDialog = null; }
                vaultManager.clearVaultPassword();
                if (info != null) {
                    showVerifyResult(vaultUri, info);
                } else {
                    Toast.makeText(MainActivity.this, "فشل التحقق: " + error, Toast.LENGTH_LONG).show();
                    showMainScreen();
                }
            }
        }.execute();
    }

    private void openVaultForRestore(final Uri vaultUri) {
        progressOpStartMs = System.currentTimeMillis();
        progressDialog = showBarDialog("جاري فتح النسخة", "فهرسة المحتويات...");
        new AsyncTask<Void, Void, VaultReader.VaultInfo>() {
            String error;
            @Override protected VaultReader.VaultInfo doInBackground(Void... params) {
                try {
                    return vaultManager.readIndexUri(vaultUri, new VaultReader.ProgressListener() {
                        @Override
                        public void onProgress(final long doneBytes, final long totalBytes, final String currentFile) {
                            runOnUiThread(new Runnable() {
                                @Override public void run() {
                                    if (progressDialog != null)
                                        setBarProgress(doneBytes, totalBytes, currentFile);
                                }
                            });
                        }
                    });
                } catch (Exception e) {
                    error = e.getMessage();
                    return null;
                }
            }
            @Override protected void onPostExecute(VaultReader.VaultInfo info) {
                if (progressDialog != null) { progressDialog.dismiss(); progressDialog = null; }
                if (info != null) {
                    showRestoreSelectScreen(vaultUri, info);
                } else {
                    Toast.makeText(MainActivity.this, "فشل فتح النسخة: " + error, Toast.LENGTH_LONG).show();
                    showMainScreen();
                }
            }
        }.execute();
    }

    /** حوار كلمة مرور اختياري قبل إنشاء النسخة (AES-256-GCM). */
    private void showBackupPasswordDialog() {
        final android.widget.LinearLayout box = new android.widget.LinearLayout(this);
        box.setOrientation(android.widget.LinearLayout.VERTICAL);
        box.setPadding(48, 24, 48, 8);
        final android.widget.CheckBox encCheck = new android.widget.CheckBox(this);
        encCheck.setText("تشفير النسخة بكلمة مرور (AES-256-GCM)");
        final android.widget.EditText pw1 = new android.widget.EditText(this);
        pw1.setHint("كلمة المرور (8 أحرف على الأقل)");
        pw1.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        pw1.setEnabled(false);
        final android.widget.EditText pw2 = new android.widget.EditText(this);
        pw2.setHint("تأكيد كلمة المرور");
        pw2.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        pw2.setEnabled(false);
        encCheck.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(android.widget.CompoundButton b, boolean checked) {
                pw1.setEnabled(checked);
                pw2.setEnabled(checked);
            }
        });
        box.addView(encCheck);
        box.addView(pw1);
        box.addView(pw2);
        android.app.AlertDialog dialog = new android.app.AlertDialog.Builder(this)
                .setTitle("خيارات النسخة الاحتياطية")
                .setView(box)
                .setPositiveButton("متابعة", null)
                .setNegativeButton("إلغاء", null)
                .create();
        dialog.setOnShowListener(new android.content.DialogInterface.OnShowListener() {
            @Override public void onShow(final android.content.DialogInterface d) {
                ((android.app.AlertDialog) d).getButton(android.app.AlertDialog.BUTTON_POSITIVE)
                        .setOnClickListener(new android.view.View.OnClickListener() {
                            @Override public void onClick(android.view.View v) {
                                if (encCheck.isChecked()) {
                                    String a = pw1.getText().toString();
                                    String b = pw2.getText().toString();
                                    if (a.length() < 8) {
                                        Toast.makeText(MainActivity.this, "كلمة المرور قصيرة (8 أحرف على الأقل)", Toast.LENGTH_SHORT).show();
                                        return;
                                    }
                                    if (!a.equals(b)) {
                                        Toast.makeText(MainActivity.this, "كلمتا المرور غير متطابقتين", Toast.LENGTH_SHORT).show();
                                        return;
                                    }
                                    vaultManager.setVaultPassword(a.toCharArray());
                                } else {
                                    vaultManager.clearVaultPassword();
                                }
                                d.dismiss();
                                vaultManager.pickCreateVaultLocation();
                            }
                        });
            }
        });
        dialog.show();
    }

    /** إن كانت النسخة مشفرة (v3) اطلب كلمة المرور أولاً، وإلا تابع مباشرة. */
    private void promptPasswordIfEncrypted(final Uri uri, final Runnable onReady) {
        new Thread(new Runnable() {
            @Override public void run() {
                final int version = vaultManager.peekVaultVersion(uri);
                runOnUiThread(new Runnable() {
                    @Override public void run() {
                        if (version == VaultFormat.FORMAT_VERSION_3) {
                            showPasswordEntryDialog(onReady);
                        } else {
                            vaultManager.clearVaultPassword();
                            onReady.run();
                        }
                    }
                });
            }
        }).start();
    }

    private void showPasswordEntryDialog(final Runnable onReady) {
        final android.widget.EditText pw = new android.widget.EditText(this);
        pw.setHint("كلمة مرور النسخة المشفرة");
        pw.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        android.app.AlertDialog dialog = new android.app.AlertDialog.Builder(this)
                .setTitle("نسخة مشفرة")
                .setMessage("هذه النسخة محمية بـ AES-256-GCM. أدخل كلمة المرور للمتابعة.")
                .setView(pw)
                .setPositiveButton("فتح", null)
                .setNegativeButton("إلغاء", new android.content.DialogInterface.OnClickListener() {
                    @Override public void onClick(android.content.DialogInterface d, int which) {
                        showMainScreen();
                    }
                })
                .create();
        dialog.setOnShowListener(new android.content.DialogInterface.OnShowListener() {
            @Override public void onShow(final android.content.DialogInterface d) {
                ((android.app.AlertDialog) d).getButton(android.app.AlertDialog.BUTTON_POSITIVE)
                        .setOnClickListener(new android.view.View.OnClickListener() {
                            @Override public void onClick(android.view.View v) {
                                String a = pw.getText().toString();
                                if (a.isEmpty()) {
                                    Toast.makeText(MainActivity.this, "أدخل كلمة المرور", Toast.LENGTH_SHORT).show();
                                    return;
                                }
                                vaultManager.setVaultPassword(a.toCharArray());
                                d.dismiss();
                                onReady.run();
                            }
                        });
            }
        });
        dialog.show();
    }

    private void doRestore(final Uri restoreRootUri) {
        // فحص التصادمات أولاً: إن وُجدت ملفات بنفس الأسماء نسأل المستخدم
        // (استبدال/تخطي) بدل أن ينشئ SAF نسخاً صامتة "(1)".
        progressOpStartMs = System.currentTimeMillis();
        progressDialog = showBarDialog("فحص وجهة الاستعادة", "التحقق من الملفات الموجودة مسبقاً...");
        final ArrayList<VaultEntry> restoreEntries = restoreInfo != null
                ? restoreInfo.entries : new ArrayList<VaultEntry>();
        final java.util.HashSet<Integer> sel = new java.util.HashSet<Integer>(selectedRestoreIndices);
        new AsyncTask<Void, Void, Integer>() {
            @Override protected Integer doInBackground(Void... params) {
                return vaultManager.countExistingCollisions(restoreRootUri, restoreEntries, sel);
            }
            @Override protected void onPostExecute(Integer collisions) {
                if (progressDialog != null) { progressDialog.dismiss(); progressDialog = null; }
                if (collisions != null && collisions > 0) {
                    new android.app.AlertDialog.Builder(MainActivity.this)
                            .setTitle("ملفات موجودة في الوجهة")
                            .setMessage("وجدنا " + collisions + " ملفاً بنفس أسماء ملفات النسخة في مجلد الاستعادة. ماذا تريد؟")
                            .setPositiveButton("تخطّي الموجود واستئناف الناقص",
                                    new android.content.DialogInterface.OnClickListener() {
                                        @Override public void onClick(android.content.DialogInterface d, int which) {
                                            vaultManager.collisionPolicy = VaultManager.CollisionPolicy.SKIP_EXISTING;
                                            startRestore(restoreRootUri);
                                        }
                                    })
                            .setNeutralButton("استبدال الموجود",
                                    new android.content.DialogInterface.OnClickListener() {
                                        @Override public void onClick(android.content.DialogInterface d, int which) {
                                            vaultManager.collisionPolicy = VaultManager.CollisionPolicy.OVERWRITE;
                                            startRestore(restoreRootUri);
                                        }
                                    })
                            .setNegativeButton("إلغاء الاستعادة", null)
                            .setCancelable(false)
                            .show();
                } else {
                    vaultManager.collisionPolicy = VaultManager.CollisionPolicy.SKIP_EXISTING;
                    startRestore(restoreRootUri);
                }
            }
        }.execute();
    }

    private void startRestore(final Uri restoreRootUri) {
        progressOpStartMs = System.currentTimeMillis();
        vaultManager.resetCancellation();
        progressDialog = showBarDialog("جاري الاستعادة", "كتابة الملفات...");
        ArrayList<VaultEntry> restoreEntries = restoreInfo != null
                ? restoreInfo.entries : new ArrayList<VaultEntry>();
        vaultManager.restoreVaultByUri(restoreVaultUri, restoreRootUri, restoreEntries, selectedRestoreIndices,
                new VaultReader.ProgressListener() {
                    @Override
                    public void onProgress(final long doneBytes, final long totalBytes, final String currentFile) {
                        runOnUiThread(new Runnable() {
                            @Override public void run() {
                                if (progressDialog != null)
                                    setBarProgress(doneBytes, totalBytes, currentFile);
                            }
                        });
                    }
                }, new VaultManager.RestoreCallback() {
                    @Override
                    public void onRestoreFinished(final boolean success, final String errorMessage) {
                        runOnUiThread(new Runnable() {
                            @Override public void run() {
                                if (progressDialog != null) { progressDialog.dismiss(); progressDialog = null; }
                                vaultManager.clearVaultPassword();
                                if (success) {
                                    String msg = (errorMessage != null && !errorMessage.isEmpty())
                                            ? errorMessage : "اكتملت الاستعادة بنجاح";
                                    Toast.makeText(MainActivity.this, msg, Toast.LENGTH_LONG).show();
                                    showMainScreen();
                                } else {
                                    Toast.makeText(MainActivity.this, "فشل الاستعادة: " + errorMessage, Toast.LENGTH_LONG).show();
                                    showMainScreen();
                                }
                            }
                        });
                    }
                });
    }

    // ==================== مساعدة ====================

    private String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " بايت";
        if (bytes < 1024 * 1024) return (bytes / 1024) + " كيلو بايت";
        if (bytes < 1024L * 1024 * 1024) return (bytes / (1024 * 1024)) + " ميغا بايت";
        return (bytes / (1024L * 1024 * 1024)) + " غيغا بايت";
    }

    private String formatDate(long millis) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault());
        return sdf.format(new Date(millis));
    }

    private String getLastPathSegment(Uri uri) {
        if (uri == null) return "";
        String s = uri.toString();
        int idx = s.lastIndexOf('/');
        return idx >= 0 ? s.substring(idx + 1) : s;
    }
}
