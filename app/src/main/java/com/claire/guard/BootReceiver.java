package com.claire.guard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

/**
 * 开机自启：实时防护开关开着就在启动完成后拉起权限监控前台服务，
 * 避免重启后防护静默失效（对标游龙 BootReceiver + KeepAlive 链路的最小版）。
 */
public class BootReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        if (!Prefs.isProtect(context) || !Prefs.isMonitor(context)) return;

        Intent svc = new Intent(context, MonitorService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(svc);
        } else {
            context.startService(svc);
        }
        // 开机后无条件补一次无障碍（不依赖监控服务是否成功启动）
        final Context app = context.getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                AccessibilityShield.ensureSelfNow(app);
                recheckDisposed(app);
            }
        }, "boot-a11y-ensure").start();
    }

    /**
     * 开机复核已处置过的包：病毒可能借重启被系统恢复，重新评估后再次处置。
     * 不依赖扩展模式，纯 App 侧兜底。
     */
    private void recheckDisposed(Context app) {
        java.util.Set<String> pending = Prefs.getPendingDispose(app);
        for (String pkg : pending) {
            try {
                MonitorEngine.AppRisk risk = MonitorEngine.assess(app, pkg);
                if (risk != null && risk.risk) {
                    MonitorEngine.cut(app, risk);
                    Prefs.addLog(app, "开机复核：重新处置「" + risk.label + "」（" + pkg + "）");
                } else {
                    // 已卸载、已加白或已无风险：移出复核清单
                    Prefs.removePendingDispose(app, pkg);
                }
            } catch (Throwable ignored) {
            }
        }
    }
}
