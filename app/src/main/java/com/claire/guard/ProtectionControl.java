package com.claire.guard;

import android.content.Context;
import android.content.Intent;

/**
 * 防护总开关的唯一控制点：主界面与防护设置页共用，保证两处行为完全一致。
 *
 * 规则（短期目标第 2 条）：
 *  - 未取得处置权限（Dhizuku / Shizuku 都不可用）时，总开关立即关闭——开着也没有
 *    任何处置能力，只会给用户"已受保护"的错觉；
 *  - 关闭总开关 = 关闭全部防护设置（启发式、行为监控、锁机防护、壁纸防护、
 *    高危命令拦截），并停止监控服务与录屏采集服务；
 *  - 开启总开关 = 打开全部对应子开关，并拉起监控服务。
 */
public final class ProtectionControl {

    private ProtectionControl() {
    }

    /** 是否具备任何一条处置权限（疾风自身为设备主人 / Shizuku shell）。 */
    public static boolean hasPrivilege(Context c) {
        return selfDeviceOwner(c) || ShizukuShell.ready();
    }

    /** 疾风自己是否就是设备所有者（严格校验管理员与设备主人组件）。 */
    private static boolean selfDeviceOwner(Context c) {
        return DhizukuGuard.isSelfDeviceOwner(c);
    }

    /**
     * 设置总开关。on=true 打开全部对应子开关并启动服务；
     * on=false 关闭全部防护设置并停止服务（用户主动停止，不走自拉起）。
     */
    public static void setEnabled(Context c, boolean on) {
        Prefs.setAllProtection(c, on);
        // 插件跟随主程序：关闭防护时插件立即停止保活/恢复/行为拦截
        AxeronBridge.syncPluginConfig(c);
        if (on) {
            try {
                c.startService(new Intent(c, MonitorService.class));
            } catch (Exception ignored) {
            }
            AudioHarassWatcher.start(c);
            WallpaperGuard.ensureBaseline(c);
            // 检测进程（溯源数据源）+ 应用内看门狗；Shizuku 通道的 shell 看门狗走后台线程
            DetectionProcess.start(c);
            DetectionWatchdog.start(c);
            // 无障碍防护：恢复被病毒批量停用的其它无障碍服务
            AccessibilityShield.start(c);
            // 常态 1 像素悬浮窗（无障碍通道；未开启无障碍时自动跳过）
            AutoGrantService.startDot();
            // 文件反加密：按开关（日常关/严格开）释放蜜罐并开始核对
            FileGuard.start(c);
            if (Prefs.isFileGuard(c)) FileGuard.deployNow(c);
            final Context app = c.getApplicationContext();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    // 重启防护后立即把无障碍服务/总开关拉起来（快路径直写 + Shizuku 兜底）
                    AccessibilityShield.ensureSelfNow(app);
                    ShizukuShell.watchdog(app, true);
                    // 系统核心应用保护随实时防护一起启动，立即检查一次（设置被冻结/卸载则恢复）
                    SystemAppGuard.ensureNow(app);
                }
            }, "guard-shell-watchdog-on").start();
        } else {
            try {
                c.stopService(new Intent(c, OcrCaptureService.class));
            } catch (Exception ignored) {
            }
            try {
                // ACTION_STOP 让服务标记为用户主动停止，避免 onDestroy 自拉起
                c.startService(new Intent(c, MonitorService.class)
                        .setAction(MonitorService.ACTION_STOP));
            } catch (Exception ignored) {
            }
            WallpaperGuard.reset();
            DetectionProcess.stop();
            DetectionWatchdog.stop();
            AccessibilityShield.stop();
            AutoGrantService.stopDot();
            FileGuard.stop();
            FileGuard.removeHoneypots(c);
            final Context app = c.getApplicationContext();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    ShizukuShell.watchdog(app, false);
                    // 关闭防护时解除设备管理员的卸载封锁，避免用户无法自行卸载
                    DhizukuGuard.release(app);
                }
            }, "guard-shell-watchdog-off").start();
        }
    }

    /**
     * 打开界面时校正总开关：未授权立即关闭（关闭会联动关闭全部防护设置）。
     *
     * @return true 表示当前处于"已开启且已授权"的正常防护状态
     */
    public static boolean ensureAuthorized(Context c) {
        if (!Prefs.isProtect(c)) return false;
        if (hasPrivilege(c)) return true;
        setEnabled(c, false);
        Prefs.addLog(c, "未检测到 Dhizuku/Shizuku 处置权限，已自动关闭实时防护并停用全部防护设置");
        return false;
    }
}
