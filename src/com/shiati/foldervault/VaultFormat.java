package com.shiati.foldervault;

/**
 * تنسيق ملف .fvault - الإصدار 1
 * 
 *構造 الملف (جميع الأرقام Big-Endian):
 * 
 * [0-3]     Magic: "FVLT" (4 بايت)
 * [4-7]     Version: int32 = 1 (4 بايت)
 * [8-15]    Creation time: int64, epoch millis (8 بايت)
 * [16-19]   Folder count: int32 (4 بايت)
 * [20-23]   File count: int32 (4 بايت)
 * [24-31]   Original total size: int64 (8 بايت)
 * [32-63]   Header SHA-256: 32 بايت (تجزئة الـ 32 بايت السابقة)
 * 
 * [64-...]  entradas المجلدات:
 *   لكل مجلد:
 *     path_length: int32 (4 بايت)
 *     path: بايتات UTF-8 (path_length بايت)
 * 
 * [...]     entradas الملفات (مع البيانات المتدفقة):
 *   لكل ملف:
 *     path_length: int32 (4 بايت)
 *     path: بايتات UTF-8 (path_length بايت)
 *     file_size: int64 (8 بايت)
 *     file_sha256: 32 بايت (تجزئة محتوى الملف)
 *     modified_time: int64 (8 بايت)
 *     file_data: file_size بايت (تُكتب/tقرأ بالتتابع)
 * 
 * [...]     تذييل الملف:
 *     "FVEND": 5 بايت (علامة نهاية الملف)
 *     Overall SHA-256: 32 بايت (تجزئة كل ما سبقه من البداية حتى نهاية آخر ملف)
 *
 * الصيغة مستقلة ذاتياً، لا تعتمد على معرّف الجهاز أو المسار القديم،
 * قابلة للتطوير بإصدار جديد، ويمكن التحقق منها قبل وبعد الاستعادة.
 */
public final class VaultFormat {
    public static final int FORMAT_VERSION = 1;

    public static final byte[] MAGIC = new byte[]{'F', 'V', 'L', 'T'};
    public static final byte[] FOOTER_MAGIC = new byte[]{'F', 'V', 'E', 'N', 'D'};

    public static final int HEADER_FIXED_SIZE = 32; // حتى قبل SHA-256 الرأسية
    public static final int HEADER_TOTAL_SIZE = 64; // بما فيها SHA-256 الرأسية
    public static final int SHA256_SIZE = 32;
    public static final int FOOTER_MAGIC_SIZE = 5;
    public static final int FOOTER_TOTAL_SIZE = FOOTER_MAGIC_SIZE + SHA256_SIZE; // 37 بايت

    // أرقام حقول 메타adata لكل ملف
    public static final int FILE_ENTRY_FIXED_SIZE = 4 + 8 + SHA256_SIZE + 8; // path_length + size + sha256 + modified

    private VaultFormat() {}
}
