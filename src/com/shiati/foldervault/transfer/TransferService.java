package com.shiati.foldervault.transfer;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;


/**
 * خدمة أمامية أثناء عمليات النقل: تمنع تجميد النظام للعملية عند نوم
 * الشاشة (قفل CPU جزئي + قفل Wi-Fi منخفض التأخير) وتعرض تقدماً في
 * الإشعارات مع زر إيقاف. تُشغَّل من TransferActivity وتُوقف عند انتهاء
 * العملية أو إلغائها. النقل نفسه يبقى في خيوط النشاط؛ هذه الخدمة
 * للبقاء حياً فقط.
 */
public class TransferService extends Service {
    private static final int NOTIF_ID = 4101;
    private static final String CHANNEL_ID = "foldervault-transfer";
    private static final String ACTION_STOP = "com.shiati.foldervault.transfer.STOP";

    /** يضعه النشاط أثناء النقل النشط؛ ينفذه زر الإيقاف في الإشعار. */
    public static volatile Runnable stopHook;
    private static volatile TransferService instance;

    private PowerManager.WakeLock wakeLock;
    private WifiManager.WifiLock wifiLock;
    private NotificationManager notificationManager;
    private String titleText = "نقل مباشر بين جهازين";

    public static void start(Context context, String title, String text) {
        try {
            Intent intent = new Intent(context, TransferService.class);
            intent.putExtra("title", title);
            intent.putExtra("text", text);
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(intent);
            } else {
                context.startService(intent);
            }
        } catch (Exception ignored) {}
    }

    public static void stop(Context context) {
        try {
            context.stopService(new Intent(context, TransferService.class));
        } catch (Exception ignored) {}
    }

    public static void setProgress(String text) {
        TransferService svc = instance;
        if (svc != null) svc.updateNotification(text);
    }

    private void updateNotification(String text) {
        try {
            if (notificationManager != null) {
                notificationManager.notify(NOTIF_ID, buildNotification(text));
            }
        } catch (Exception ignored) {}
    }

    private Notification buildNotification(String text) {
        Intent stopIntent = new Intent(this, TransferService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPending = PendingIntent.getService(this, 0, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setContentTitle(titleText)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_upload_done)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .addAction(new Notification.Action.Builder(
                        android.R.drawable.ic_menu_close_clear_cancel, "إيقاف النقل", stopPending).build())
                .build();
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        notificationManager = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26 && notificationManager != null) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "النقل المباشر", NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("إشعار عملية النقل المباشر الجارية");
            notificationManager.createNotificationChannel(channel);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            Runnable hook = stopHook;
            if (hook != null) {
                try { hook.run(); } catch (Exception ignored) {}
            }
            stopSelf();
            return START_NOT_STICKY;
        }
        String title = intent != null ? intent.getStringExtra("title") : null;
        if (title != null && !title.isEmpty()) titleText = title;
        String text = intent != null ? intent.getStringExtra("text") : "جارٍ النقل...";
        acquireLocks();
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(NOTIF_ID, buildNotification(text),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } else {
                startForeground(NOTIF_ID, buildNotification(text));
            }
        } catch (Exception ignored) {
            try { startForeground(NOTIF_ID, buildNotification(text)); } catch (Exception ignored2) {}
        }
        return START_NOT_STICKY;
    }

    private void acquireLocks() {
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null && (wakeLock == null || !wakeLock.isHeld())) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "FolderVault:TransferService");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire();
            }
        } catch (Exception ignored) {}
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null && (wifiLock == null || !wifiLock.isHeld())) {
                int mode = Build.VERSION.SDK_INT >= 29
                        ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                        : WifiManager.WIFI_MODE_FULL;
                wifiLock = wm.createWifiLock(mode, "FolderVault:TransferService");
                wifiLock.setReferenceCounted(false);
                wifiLock.acquire();
            }
        } catch (Exception ignored) {}
    }

    private void releaseLocks() {
        try { if (wakeLock != null && wakeLock.isHeld()) wakeLock.release(); } catch (Exception ignored) {}
        try { if (wifiLock != null && wifiLock.isHeld()) wifiLock.release(); } catch (Exception ignored) {}
        wakeLock = null;
        wifiLock = null;
    }

    @Override
    public void onDestroy() {
        releaseLocks();
        if (instance == this) instance = null;
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }
}
