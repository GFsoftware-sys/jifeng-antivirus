package com.claire.guard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.SystemClock;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * 命令拦截事件总线：拦截引擎与 UI 完全解耦。
 * 引擎只产出 CommandShieldEvent；本类负责四件事：
 *   1. 短期豁免检查（24h 同指纹不弹页，仍记日志与统计）
 *   2. 结构化日志 + 拦截统计落盘（Prefs）
 *   3. 高危「执行前直接阻止」的近似兑现：full-screen intent 立即拉起紧急介入页（EmergencyActivity 订阅渲染）
 *   4. 中危按配置（shield_medium_confirm）弹页二次确认或仅通知
 */
public final class CommandShieldBus {

    public static final String CHANNEL_ID = "jf_cmd_shield";
    private static final int NOTIFY_ID_HIGH = 4201;
    private static final int NOTIFY_ID_MED = 4202;

    /** 待处理拦截事件：引擎发布、EmergencyActivity 订阅消费（取后清空）。 */
    private static volatile CommandShieldEvent lastEvent;
    /** 全屏拉起节流：连续高危命令不再每条都拉一次紧急介入。 */
    private static long lastFullScreenAt;

    private CommandShieldBus() {
    }

    /**
     * 统一拦截通道入口：evaluate（引擎判定）→ publish（豁免/日志/通知/拉起）。
     * 所有来源（hook/proc/无障碍/内联调用）只调用这一个方法，返回本次判定事件（LOW 也返回，携带日志所需字段）。
     */
    public static CommandShieldEvent interceptCommand(Context c, String cmd, String pkg, int uid, String channel) {
        CommandShieldEvent ev = CommandShieldEngine.evaluate(cmd, pkg, uid, channel);
        publish(c, ev);
        return ev;
    }

    public static void publish(Context c, CommandShieldEvent ev) {
        if (c == null || ev == null || !Prefs.isShield(c)) return;

        boolean blocking = CommandShieldEvent.LEVEL_HIGH.equals(ev.level)
                || CommandShieldEvent.LEVEL_MED.equals(ev.level);
        if (blocking && Prefs.isExempt(c, ev.fingerprint)) {
            ev.action = CommandShieldEvent.ACTION_EXEMPT; // 24h 豁免：不弹页
            record(c, ev);
            return;
        }
        record(c, ev);
        if (CommandShieldEvent.LEVEL_LOW.equals(ev.level)) return; // 低/放行：仅日志与统计

        lastEvent = ev;
        if (CommandShieldEvent.LEVEL_HIGH.equals(ev.level)) {
            notify(c, ev, true);
        } else if (Prefs.isShieldMediumConfirm(c)) {
            notify(c, ev, true); // 中危默认阻止 + 弹页二次确认
        } else {
            notify(c, ev, false); // 中危不确认：仅通知，点击进拦截记录
        }
    }

    /** 页面订阅：取出待处理拦截事件（单次消费）。 */
    public static CommandShieldEvent take() {
        CommandShieldEvent e = lastEvent;
        lastEvent = null;
        return e;
    }

    // ---------- 日志与统计 ----------

    private static void record(Context c, CommandShieldEvent ev) {
        String day = new SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(new Date(ev.timeMillis));
        Prefs.addShieldLog(c, ev.toJson());
        Prefs.recordShieldStat(c, day, ev.level, ev.threatCategory, ev.action);
        if (!CommandShieldEvent.LEVEL_LOW.equals(ev.level)) {
            Prefs.addLog(c, ev.threatCategory + "（" + ev.level + "）来源：" + ev.pkg
                    + (CommandShieldEvent.ACTION_EXEMPT.equals(ev.action) ? "，命中豁免未弹页" : "，已发布拦截事件"));
        }
    }

    // ---------- 通知与拉起 ----------

    private static void notify(Context c, CommandShieldEvent ev, boolean fullScreen) {
        try {
            boolean allowFull = fullScreen
                    && SystemClock.elapsedRealtime() - lastFullScreenAt >= 3000;
            if (allowFull) lastFullScreenAt = SystemClock.elapsedRealtime();
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "高危命令拦截",
                        NotificationManager.IMPORTANCE_HIGH);
                ch.setDescription("命令威胁判定与拦截告警");
                nm.createNotificationChannel(ch);
            }
            Intent it = new Intent(c, EmergencyActivity.class);
            it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(c, NOTIFY_ID_HIGH, it,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

            Notification.Builder b;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                b = new Notification.Builder(c, CHANNEL_ID);
            } else {
                b = new Notification.Builder(c);
            }
            b.setSmallIcon(android.R.drawable.ic_dialog_alert)
                    .setContentTitle("疾风反病毒 · " + ev.threatCategory)
                    .setContentText((ev.pkg.isEmpty() ? "未知来源" : ev.pkg) + " 的命令已被拦截，点击查看处置")
                    .setAutoCancel(true)
                    .setPriority(Notification.PRIORITY_MAX)
                    .setCategory(Notification.CATEGORY_ALARM)
                    .setContentIntent(pi);
            if (allowFull) {
                b.setFullScreenIntent(pi, true); // 锁屏/全屏直达紧急介入页（执行前直接阻止的近似兑现）
            }
            nm.notify(CommandShieldEvent.LEVEL_HIGH.equals(ev.level) ? NOTIFY_ID_HIGH : NOTIFY_ID_MED, b.build());
        } catch (Exception ignored) {
            // 通知权限被拒或个别 ROM 限制：事件仍在总线上，页面/历史均可查
        }
    }
}