package android.database;
/** Stub خفيف للاختبارات headless. */
public interface Cursor {
    boolean moveToFirst();
    long getLong(int columnIndex);
    void close();
}
