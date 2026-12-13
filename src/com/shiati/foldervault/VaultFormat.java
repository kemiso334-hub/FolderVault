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

    // v2: بيانات وصفية بلا بصمة لكل ملف (البصمات في فهرس ختامي) + كتلة امتداد.
    // v3: مثل v2 لكن بيانات كل ملف مشفرة AES-256-GCM (نون مستقل + وسم لكل ملف).
    // القارئ يدعم 1 و2 و3؛ الكاتب يكتب 2 بلا كلمة مرور و3 معها.
    public static final int FORMAT_VERSION_2 = 2;
    public static final int FORMAT_VERSION_3 = 3;

    // كتلة الامتداد بعد الترويسة في v2/v3:
    // extLen(int32, شامل نفسه) + flags(int32) + volumeIndex(int16) + volumeCount(int16)
    // حقول الأجزاء محجوزة للتقسيم/الاستئناف مستقبلاً دون تغيير الصيغة.
    public static final int EXT_BLOCK_SIZE = 12;
    public static final int SALT_SIZE = 16;
    public static final int CRYPTO_BLOCK_SIZE = SALT_SIZE + 4; // ملح + عدد تكرارات PBKDF2
    public static final int GCM_NONCE_SIZE = 12;
    public static final int GCM_TAG_BITS = 128;
    // مقاطع GCM: كل مقطع (حتى 1MB) له نون مشتق ووسم مستقل، فيبقى فك
    // التشفير متدفقاً بذاكرة محدودة على كل موفري التشفير دون عزل.
    public static final int GCM_SEGMENT_SIZE = 1024 * 1024;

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
