package com.claire.guard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;

/**
 * 扩展模式告警入口：AxManager 插件（ADB shell 权限）发现并封堵病毒后，
 * 通过显式广播唤出主程序的「自动拦截」覆盖层（不是音量键版本）。
 *
 * <p>接收器在 Manifest 中声明 {@code android:permission="android.permission.DUMP"}，
 * 只有 shell / root / system 能发送，普通第三方应用无法伪造告警。</p>
 */
public class GuardAlertReceiver extends BroadcastReceiver {

    public static final String ACTION = "com.claire.guard.action.PLUGIN_ALERT";

    /** 同一来源/同一应用短时间内的重复告警只处理一次，避免连续弹多个紧急介入。 */
    private static final long TYPE_GAP_MS = 2000;
    private static final long PKG_GAP_MS = 8000;
    private static String lastType = "";
    private static long lastTypeAt;
    private static String lastPkg = "";
    private static long lastPkgAt;

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String type = intent.getStringExtra("type");
        String reason = intent.getStringExtra("reason");
        String pkg = intent.getStringExtra("pkg");

        // 插件达到升级阈值：冻结 + 循环强停后通知主程序强制卸载
        if ("quarantine".equals(type)) {
            handleQuarantine(context, pkg);
            return;
        }

        // 文件蜜罐 / 近实时打断：无法定位具体应用，只做高危提示
        if ("honey".equals(type) || "shell".equals(type)) {
            synchronized (GuardAlertReceiver.class) {
                long now = SystemClock.elapsedRealtime();
                if (type.equals(lastType) && now - lastTypeAt < TYPE_GAP_MS) return;
                lastType = type;
                lastTypeAt = now;
            }
            String source = "honey".equals(type) ? "文件蜜罐" : "近实时打断";
            String msg = "来源：扩展模式 · AxManager 插件（" + source + "）\n"
                    + (reason == null || reason.isEmpty()
                    ? "插件已打断一条针对受保护对象的高危操作" : reason);
            if (AutoGrantService.isRunning()) {
                AutoGrantService.showDefenseCover("插件拦截", msg);
            }
            Prefs.addLog(context, "【插件拦截】" + source + "：" + msg.replace('\n', ' '));
            return;
        }

        if (pkg == null || pkg.isEmpty()) return;
        if (pkg.equals(context.getPackageName())) return;
        if (SystemAppGuard.isProtected(pkg)) return;

        // 行为广播：累计拦截次数，达到阈值由主程序兜底升级为强制卸载
        if ("behavior".equals(type)) {
            int n = Prefs.bumpPluginIntercept(context, pkg);
            if (n >= Prefs.QUARANTINE_THRESHOLD && Prefs.isQuarantineUpgrade(context)) {
                handleQuarantine(context, pkg);
                return;
            }
        }

        synchronized (GuardAlertReceiver.class) {
            long now = SystemClock.elapsedRealtime();
            if (pkg.equals(lastPkg) && now - lastPkgAt < PKG_GAP_MS) return;
            lastPkg = pkg;
            lastPkgAt = now;
        }

        String label = labelOf(context, pkg);
        StringBuilder msg = new StringBuilder();
        msg.append("来源：扩展模式 · AxManager 插件（ADB shell 权限）\n");
        msg.append("应用：").append(label).append("（").append(pkg).append("）\n");
        msg.append("处置：").append(reason == null || reason.isEmpty()
                ? "插件已 disable-user 封堵并吊销危险权限" : reason);

        if (AutoGrantService.isRunning()) {
            // 无障碍覆盖层：与自动拦截同层，病毒锁机页压不住
            AutoGrantService.showDefenseCover("插件拦截", msg.toString());
        } else {
            // 无障碍未开启：退回应用内紧急介入页（同一时间只保留一个实例）
            Intent fallback = new Intent(context, EmergencyActivity.class)
                    .putExtra("plugin_alert", msg.toString());
            EmergencyActivity.launch(context, fallback, false);
        }
        Prefs.addLog(context, "【插件拦截】AxManager 插件封堵「" + label + "」（" + pkg + "）");
    }

    /**
     * 升级处置：同一应用被插件拦截后仍反复自启达到阈值。
     * 插件侧已完成冻结 + 循环强停；这里由主程序执行强制卸载。
     */
    private static void handleQuarantine(Context context, String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        if (!Prefs.isQuarantineUpgrade(context)) return;
        if (pkg.equals(context.getPackageName())) return;
        if (SystemAppGuard.isProtected(pkg)) return;
        if (Prefs.isWhitelisted(context, pkg)) return;

        String label = labelOf(context, pkg);
        int n = Prefs.bumpPluginIntercept(context, pkg);
        Prefs.addLog(context, "【升级处置】插件上报「" + label + "」达到 " + n
                + " 次拦截仍自启，开始强制卸载");
        if (AutoGrantService.isRunning()) {
            AutoGrantService.showDefenseCover("升级处置",
                    "「" + label + "」多次拦截后仍反复自启，正在强制卸载…");
        }
        final Context app = context.getApplicationContext();
        final String fpkg = pkg;
        final String flabel = label;
        new Thread(new Runnable() {
            @Override
            public void run() {
                MonitorEngine.forceRemove(app, fpkg, flabel);
            }
        }, "force-remove").start();
    }

    private static String labelOf(Context context, String pkg) {
        try {
            android.content.pm.PackageManager pm = context.getPackageManager();
            android.content.pm.ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            return pm.getApplicationLabel(ai).toString();
        } catch (Throwable t) {
            return pkg;
        }
    }
}
