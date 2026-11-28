package com.claire.guard;

import android.content.Context;
import android.os.SystemClock;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 检测进程：用 Shizuku 的 shell 权限持续观测系统（普通应用拿不到他包进程与真实前台），
 * 为后续"溯源"（谁覆盖了防护层 / 谁加密了文件）提供归因数据。
 *
 * 观测内容（10 秒一轮，后台线程）：
 *  - 真实前台应用（dumpsys activity，不依赖无障碍开关）；
 *  - 前台应用出现时间表（每个包最近一次在前台的时刻，溯源时间点用）；
 *  - 心跳（供 DetectionWatchdog 判断本进程是否卡死）。
 *
 * 进程被病毒杀死后由两层看门狗恢复：应用内 DetectionWatchdog 重启本循环，
 * Shizuku 进程内的 shell 看门狗（ShellUserService）重新拉起整个疾风进程。
 */
public final class DetectionProcess {

    private static final long INTERVAL_MS = 10_000;
    /** 前台切换的偏中解析：ActivityRecord{... u0 com.foo/.Main ...}。 */
    private static final Pattern FG_PATTERN = Pattern.compile("\\bu\\d+\\s+([A-Za-z][A-Za-z0-9_.]*)/");

    private static volatile boolean running;
    private static volatile long heartbeatAt;
    private static volatile String foreground = "";
    /** 包名 → 最近一次在前台的时刻（毫秒）。 */
    private static final Map<String, Long> LAST_FOREGROUND = new HashMap<>();
    private static Thread thread;

    private DetectionProcess() {
    }

    /** 启动检测进程（幂等）。 */
    public static synchronized void start(final Context c) {
        if (running) return;
        running = true;
        final Context app = c.getApplicationContext();
        thread = new Thread(new Runnable() {
            @Override
            public void run() {
                loop(app);
            }
        }, "guard-detect");
        thread.setDaemon(true);
        thread.start();
    }

    public static synchronized void stop() {
        running = false;
        thread = null;
    }

    public static boolean isRunning() {
        return running;
    }

    /** 最近一次成功观测的时刻（elapsedRealtime）；0 表示尚未成功观测。 */
    public static long heartbeatAt() {
        return heartbeatAt;
    }

    /** 检测进程观测到的真实前台包名（无障碍未开时也能用）；未知返回空串。 */
    public static String foregroundPkg() {
        return foreground;
    }

    /** 溯源：该应用最近一次出现在前台的时刻（毫秒），从未出现返回 0。 */
    public static long lastForegroundAt(String pkg) {
        if (pkg == null) return 0;
        synchronized (LAST_FOREGROUND) {
            Long t = LAST_FOREGROUND.get(pkg);
            return t == null ? 0 : t;
        }
    }

    /** 溯源文案：给处置日志/弹窗用。 */
    public static String attribution(String pkg) {
        long t = lastForegroundAt(pkg);
        if (t == 0) return "";
        java.text.SimpleDateFormat f =
                new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.getDefault());
        return "该应用最近一次在前台：" + f.format(new java.util.Date(t));
    }

    private static void loop(Context app) {
        while (running) {
            try {
                if (ShizukuShell.ready()) {
                    String out = ShizukuShell.exec(app,
                            "dumpsys activity activities | grep -m 1 -E 'mResumedActivity|topResumedActivity'");
                    String pkg = parsePkg(out);
                    if (!pkg.isEmpty()) {
                        foreground = pkg;
                        synchronized (LAST_FOREGROUND) {
                            LAST_FOREGROUND.put(pkg, System.currentTimeMillis());
                        }
                    }
                    heartbeatAt = SystemClock.elapsedRealtime();
                }
            } catch (Throwable ignored) {
            }
            try {
                Thread.sleep(INTERVAL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private static String parsePkg(String out) {
        if (out == null || out.isEmpty()) return "";
        Matcher m = FG_PATTERN.matcher(out);
        if (m.find()) return m.group(1);
        return "";
    }
}
