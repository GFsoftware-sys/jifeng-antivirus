package com.claire.guard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;

/**
 * 主动防御触发后的用户提醒：优先直接弹出 AlertActivity，
 * 后台启动受限（未获悬浮窗等豁免）时退化为最高优先级通知，
 * 点击通知仍会打开弹窗。确诊木马时附带 ADB 调试风险警示。
 */
public final class AlertHelper {

    private static final String CHANNEL_ID = "alert_channel";
    private static final int NOTIFICATION_ID = 1002;
    /** 同一应用/同一标题 8 秒内只弹一次；全局 1.5 秒内不叠第二个弹窗。 */
    private static final long GLOBAL_GAP_MS = 1500;
    private static final long SAME_GAP_MS = 8000;
    private static long lastAt;
    private static String lastKey = "";

    private AlertHelper() {
    }

    public static void show(Context c, String title, String message, String pkg) {
        Context app = c.getApplicationContext();
        String key = (pkg == null ? "" : pkg) + "|" + title;
        synchronized (AlertHelper.class) {
            long now = SystemClock.elapsedRealtime();
            if (now - lastAt < GLOBAL_GAP_MS) return;
            if (key.equals(lastKey) && now - lastAt < SAME_GAP_MS) return;
            lastAt = now;
            lastKey = key;
        }

        // 尝试直接弹窗：持有 SYSTEM_ALERT_WINDOW 等豁免时后台也能启动；
        // 失败则静默交给通知兜底
        try {
            Intent alert = alertIntent(app, title, message, pkg)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                            | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            app.startActivity(alert);
        } catch (Exception ignored) {
        }
        postNotification(app, title, message, pkg);
    }

    private static Intent alertIntent(Context c, String title, String message, String pkg) {
        return new Intent(c, AlertActivity.class)
                .putExtra("title", title)
                .putExtra("message", message)
                .putExtra("pkg", pkg == null ? "" : pkg);
    }

    private static void postNotification(Context c, String title, String message, String pkg) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        try {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                    "安全警报", NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("主动防御拦截木马时的紧急提醒");
            nm.createNotificationChannel(channel);
        } catch (Exception ignored) {
        }

        PendingIntent pi = PendingIntent.getActivity(c, 1001,
                alertIntent(c, title, message, pkg).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder builder = android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O
                ? new Notification.Builder(c, CHANNEL_ID)
                : new Notification.Builder(c);
        Notification notification = builder
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(new Notification.BigTextStyle().bigText(message))
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setPriority(Notification.PRIORITY_MAX)
                .setCategory(Notification.CATEGORY_ALARM)
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build();
        try {
            nm.notify(NOTIFICATION_ID, notification);
        } catch (Exception ignored) {
            // 未授予通知权限时无法提示，处置动作（吊销/断进程）已先行完成
        }
    }
}
