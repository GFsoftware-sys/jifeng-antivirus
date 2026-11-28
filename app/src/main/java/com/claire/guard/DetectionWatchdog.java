package com.claire.guard;

import android.content.Context;
import android.os.SystemClock;

/**
 * 检测进程看门狗（应用内层）：15 秒一轮，负责三件事：
 *  1) Shizuku 通道自愈——持久绑定断开时重建；
 *  2) shell 侧看门狗保持开启——疾风主进程被病毒杀死时由 Shizuku 进程重新拉起；
 *  3) 检测进程心跳检查——60 秒无心跳（死循环/卡死）就重启检测循环。
 *
 * 两层看门狗分工：本类只在应用进程存活时有效；应用进程被杀后由
 * ShellUserService 内的 shell 线程（pidof + am 拉起）兜底，二者互相补位。
 */
public final class DetectionWatchdog {

    private static final long INTERVAL_MS = 15_000;
    /** 检测进程心跳超时：两个观测周期没成功即判定卡死。 */
    private static final long HEARTBEAT_TIMEOUT_MS = 60_000;

    private static volatile boolean running;
    private static Thread thread;
    private static long lastRestartLogAt;

    private DetectionWatchdog() {
    }

    public static synchronized void start(final Context c) {
        if (running) return;
        running = true;
        final Context app = c.getApplicationContext();
        thread = new Thread(new Runnable() {
            @Override
            public void run() {
                loop(app);
            }
        }, "guard-watchdog");
        thread.setDaemon(true);
        thread.start();
    }

    public static synchronized void stop() {
        running = false;
        thread = null;
    }

    private static void loop(Context app) {
        while (running) {
            try {
                Thread.sleep(INTERVAL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            try {
                if (!Prefs.isProtect(app)) continue;

                // ① 内置 Stellar 通道 + ② shell 侧看门狗（阶段 1 暂为 no-op）
                ShizukuShell.watchdog(app, true);

                // ③ 系统核心应用保护：设置等被病毒冻结/卸载时自动恢复（30 秒节流）
                SystemAppGuard.ensure(app);

                // ④ 检测进程心跳：卡死或无心跳即重启
                long hb = DetectionProcess.heartbeatAt();
                boolean stale = !DetectionProcess.isRunning()
                        || (hb > 0 && SystemClock.elapsedRealtime() - hb > HEARTBEAT_TIMEOUT_MS);
                if (stale) {
                    DetectionProcess.stop();
                    DetectionProcess.start(app);
                    long now = System.currentTimeMillis();
                    if (now - lastRestartLogAt > 60_000) {
                        lastRestartLogAt = now;
                        Prefs.addLog(app, "检测进程心跳异常，看门狗已重启检测循环");
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }
}
