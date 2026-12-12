package com.shiati.foldervault;

import android.net.Uri;

/**
 * تمثيل إدخال (مجلد أو ملف) داخل النسخة الاحتياطية.
 * sourceUri يُستخدم لقراءة المحتوى الأصلي وقت إنشاء النسخة (للملفات فقط).
 */
public class VaultEntry {
    public boolean isFolder;
    public String relativePath; // المسار النسبي داخل النسخة (بمُفصِّل "/")
    public long size; // للحامل فقط: حجم الملف بايت
    public byte[] sha256; // للحامل فقط: تجزئة SHA-256 للمحتوى
    public long modifiedTime; // وقت التعديل الأخير بالمللي ثانية
    public Uri sourceUri; // URI المصدر لقراءة المحتوى (file:// أو content://)

    public VaultEntry(boolean isFolder, String relativePath, long size, byte[] sha256, long modifiedTime) {
        this(isFolder, relativePath, size, sha256, modifiedTime, null);
    }

    public VaultEntry(boolean isFolder, String relativePath, long size, byte[] sha256, long modifiedTime, Uri sourceUri) {
        this.isFolder = isFolder;
        this.relativePath = relativePath;
        this.size = size;
        this.sha256 = sha256;
        this.modifiedTime = modifiedTime;
        this.sourceUri = sourceUri;
    }

    public String getName() {
        int idx = relativePath.lastIndexOf('/');
        if (idx < 0) return relativePath;
        return relativePath.substring(idx + 1);
    }

    public String getParentPath() {
        int idx = relativePath.lastIndexOf('/');
        if (idx < 0) return "";
        return relativePath.substring(0, idx);
    }

    @Override
    public String toString() {
        return relativePath + (isFolder ? " [مجلد]" : " [ملح " + size + " بايت]");
    }
}
