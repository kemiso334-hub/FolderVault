package android.content;

import android.net.Uri;
import android.database.Cursor;

import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.InputStream;

/**
 * Stub خفيف لـ ContentResolver: يفتح ملفات file:// مباشرة من القرص.
 */
public class ContentResolver {
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        return null;
    }

    public InputStream openInputStream(Uri uri) throws FileNotFoundException {
        String s = uri.toString();
        if (s.startsWith("file://")) s = s.substring("file://".length());
        return new FileInputStream(s);
    }
}
