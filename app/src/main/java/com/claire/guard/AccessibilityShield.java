package com.claire.guard;

import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.ContentObserver;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;

/**
 * 无障碍防护 + 疾风自我保活（融合方案）。
 *
 * 两条通道，按能力自动选择：
 *  1) 快路径：应用被 ADB 授予 WRITE_SECURE_SETTINGS 时，直接写 Settings.Secure，
 *     并用 ContentObserver 监听启用列表/总开关的变化——病毒一改就在 500ms 内写回，
 *     不需要起 shell 进程，百元机也没有轮询开销；
 *  2) 兜底：没有该权限（或组件/包被 shell 级禁用）时，走 Shizuku 通道：
 *     10 秒一次轮询 + pm enable 恢复组件，仍保留原有的“恢复其它被恶意停用的
 *     无障碍服务”能力。
 *
 * 另外还负责：防护重新开启 / 开机 / 权限授予后，把疾风自己的无障碍服务与
 * accessibility_enabled 总开关自动补回（此前只检查列表、不看总开关，
 * 导致“服务在列表里但开关被关掉”时永远不会自动拉起）。
 */
public final class AccessibilityShield {

    private static final long POLL_MS = 10_000;
    /** ContentObserver 防抖：病毒高频改写时避免跟着高频写回、反复触发系统重绑定。 */
    private static final long DEBOUNCE_MS = 500;
    private static final long LOG_THROTTLE_MS = 30_000;
    private static final String PERM_WRITE_SECURE =
            "android.permission.WRITE_SECURE_SETTINGS";

    private static volatile boolean running;
    private static Thread thread;
    private static Handler handler;
    private static ContentObserver observer;
    private static Runnable fastTask;
    private static Context appContext;
    private static volatile boolean writeGranted;
    private static volatile int generation;
    private static String lastRestoredSig = "";
    private static long lastLogAt;
    private static long lastWriteLogAt;
    /** 澎湃 OS 对无障碍写入的退避：系统把写入撤销后暂停重试，避免“开开又关上”的死循环。 */
    private static volatile long hyperOsBackoffUntil;
    private static volatile long lastHyperOsWriteAt;
    private static volatile int hyperOsFailCount;

    private AccessibilityShield() {
    }

    public static synchronized void start(Context c) {
        if (running) return;
        running = true;
        final Context app = c.getApplicationContext();
        appContext = app;
        writeGranted = hasWrite(app);
        if (handler == null) handler = new Handler(Looper.getMainLooper());
        ensureObserver(app);
        final int gen = ++generation;
        thread = new Thread(new Runnable() {
            @Override
            public void run() {
                while (running && generation == gen) {
                    try {
                        tick(app);
                    } catch (Throwable ignored) {
                        // 单轮异常不终止防护线程
                    }
                    try {
                        Thread.sleep(POLL_MS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        }, "guard-a11y-shield");
        thread.setDaemon(true);
        thread.start();
    }

    public static synchronized void stop() {
        running = false;
        generation++;
        thread = null;
        if (handler != null) {
            if (fastTask != null) handler.removeCallbacks(fastTask);
            fastTask = null;
        }
        if (observer != null) {
            try {
                if (appContext != null) {
                    appContext.getContentResolver().unregisterContentObserver(observer);
                }
            } catch (Exception ignored) {
            }
            observer = null;
        }
    }

    /** 防护开启 / 开机 / 返回应用时调用：立即把无障碍服务与总开关拉起来。 */
    public static void ensureSelfNow(Context c) {
        if (c == null || !Prefs.isProtect(c)) return;
        try {
            String cur = Settings.Secure.getString(
                    c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            // 快路径：有 WRITE_SECURE_SETTINGS，直接本地写回（无需 Shizuku）
            // 澎湃 OS 会限制第三方直写，统一交给 ensureSelfSettings 内的退避逻辑处理
            if (hasWrite(c)) ensureSelfSettings(c, cur, true);
            // 兜底：组件/包被 pm disable 时只有 shell 能恢复（force=true 跳过节流）
            if (ShizukuShell.ready()) {
                ShizukuShell.keepSelfAccessibility(c, cur, true);
            }
        } catch (Throwable t) {
            Prefs.addLog(c, "无障碍保活：自动拉起失败（" + t + "）");
        }
    }

    private static void tick(Context c) {
        if (!Prefs.isProtect(c)) return;
        if (!writeGranted && hasWrite(c)) {
            writeGranted = true;
            ensureObserver(c);
        }
        boolean shell = ShizukuShell.ready();
        if (!shell && !writeGranted) return;

        String raw;
        if (writeGranted) {
            raw = Settings.Secure.getString(c.getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        } else {
            raw = ShizukuShell.exec(c, "settings get secure enabled_accessibility_services");
        }
        if (raw == null) return;
        raw = raw.trim();
        if ("null".equals(raw)) raw = "";

        // 澎湃 OS：检测写入是否被系统立刻撤销。被撤销则进入退避，避免每 10 秒
        // 写一次又被关一次，同时也给日志留下明确原因，方便用户按提示放行后台。
        if (writeGranted && DeviceCompat.isHyperOs()) {
            long now = SystemClock.elapsedRealtime();
            boolean listed = containsOwner(raw, c.getPackageName());
            int master = 1;
            try {
                master = Settings.Secure.getInt(c.getContentResolver(),
                        Settings.Secure.ACCESSIBILITY_ENABLED, 1);
            } catch (Throwable ignored) {
            }
            boolean revoked = lastHyperOsWriteAt > 0
                    && now - lastHyperOsWriteAt < 20_000 && (!listed || master != 1);
            if (revoked) {
                hyperOsFailCount++;
                long backoff = hyperOsFailCount >= 3 ? 30 * 60_000L : 5 * 60_000L;
                hyperOsBackoffUntil = now + backoff;
                lastHyperOsWriteAt = 0;
                Prefs.addLog(c, "澎湃OS拦截了无障碍自动写回（疾风服务被系统关闭）；"
                        + "已暂停自动写回 " + (backoff / 60_000) + " 分钟。"
                        + "请在系统设置中允许疾风自启动、电池设为无限制，然后手动开启无障碍");
            } else if (listed && master == 1
                    && now - lastHyperOsWriteAt > 30_000) {
                hyperOsFailCount = 0;
            }
        }

        if (shell) {
            PackageManager pm = c.getPackageManager();
            java.util.Set<String> frozen = Prefs.getFrozenApps(c);
            int restored = 0;
            StringBuilder names = new StringBuilder();

            for (String item : raw.split(":")) {
                if (item.isEmpty()) continue;
                ComponentName cn = ComponentName.unflattenFromString(item);
                if (cn == null) continue;
                String owner = cn.getPackageName();
                if (owner == null || owner.isEmpty()) continue;

                // 不恢复已判定恶意的服务，否则等于帮病毒重开
                if (Prefs.isA11yBlocked(c, owner)) continue;
                if (Prefs.isBlacklisted(c, owner)) continue;
                if (frozen.contains(owner)) continue;
                int pkgState;
                try {
                    pkgState = pm.getApplicationEnabledSetting(owner);
                } catch (Exception e) {
                    continue;
                }
                if (pkgState == PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                        || pkgState == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
                        || pkgState == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED) {
                    ShizukuShell.exec(c, "pm enable --user 0 " + owner);
                    restored++;
                    appendName(names, owner);
                    continue;
                }

                int compState;
                try {
                    compState = pm.getComponentEnabledSetting(cn);
                } catch (Exception e) {
                    continue;
                }
                if (compState == PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                        || compState == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
                        || compState == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED) {
                    ShizukuShell.exec(c, "pm enable --user 0 " + cn.flattenToString());
                    restored++;
                    appendName(names, owner);
                }
            }

            if (restored > 0) {
                String sig = names.toString();
                long now = SystemClock.elapsedRealtime();
                if (!sig.equals(lastRestoredSig) || now - lastLogAt > LOG_THROTTLE_MS) {
                    lastRestoredSig = sig;
                    lastLogAt = now;
                    Prefs.addLog(c, "无障碍防护：检测到 " + restored
                            + " 个无障碍服务被恶意停用（仍在使用列表中），已全部恢复：" + sig.trim());
                }
            }
        }

        // 疾风自己的保活：快路径直接写设置；组件级禁用再交给 Shizuku
        if (writeGranted) ensureSelfSettings(c, raw, false);
        if (shell) ShizukuShell.keepSelfAccessibility(c, raw, false);
    }

    private static void scheduleFast(final Context c) {
        if (!running || handler == null) return;
        if (fastTask == null) {
            fastTask = new Runnable() {
                @Override
                public void run() {
                    try {
                        if (!Prefs.isProtect(c)) return;
                        String cur = Settings.Secure.getString(c.getContentResolver(),
                                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
                        ensureSelfSettings(c, cur, false);
                        if (ShizukuShell.ready()) {
                            ShizukuShell.keepSelfAccessibility(c, cur, false);
                        }
                    } catch (Throwable ignored) {
                    }
                }
            };
        }
        handler.removeCallbacks(fastTask);
        handler.postDelayed(fastTask, DEBOUNCE_MS);
    }

    private static synchronized void ensureObserver(final Context c) {
        if (!writeGranted || observer != null || handler == null) return;
        observer = new ContentObserver(handler) {
            @Override
            public void onChange(boolean selfChange) {
                scheduleFast(c);
            }
        };
        ContentResolver cr = c.getContentResolver();
        cr.registerContentObserver(Settings.Secure.getUriFor(
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES), false, observer);
        cr.registerContentObserver(Settings.Secure.getUriFor(
                Settings.Secure.ACCESSIBILITY_ENABLED), false, observer);
        Prefs.addLog(c, "无障碍保活：WRITE_SECURE_SETTINGS 快路径已启用（设置变更即时写回）");
    }

    /**
     * 直接把疾风补回 enabled_accessibility_services，并把 accessibility_enabled 置 1。
     * 仅在已获 WRITE_SECURE_SETTINGS 时有效；写回时保留列表里其它应用的服务。
     */
    private static boolean ensureSelfSettings(Context c, String cur, boolean forceLog) {
        if (!hasWrite(c)) return false;
        // 澎湃OS：系统会把第三方写回判定为异常并反复关闭无障碍服务（表现为开关闪烁、
        // 触控卡顿）。这里彻底停止自动写回，只保留 shell 组件级恢复，避免影响日常使用。
        if (DeviceCompat.isHyperOs()) {
            long now = SystemClock.elapsedRealtime();
            if (forceLog || now - lastWriteLogAt > LOG_THROTTLE_MS) {
                lastWriteLogAt = now;
                Prefs.addLog(c, "澎湃OS：已停止自动写回无障碍设置，"
                        + "请手动开启无障碍或放行自启动/电池限制");
            }
            return false;
        }
        boolean hyper = DeviceCompat.isHyperOs();
        String self = new ComponentName(c, AutoGrantService.class).flattenToString();
        boolean changed = false;
        try {
            boolean listed = containsOwner(cur, c.getPackageName());
            if (!listed) {
                String next = (cur == null || cur.trim().isEmpty() || "null".equals(cur.trim()))
                        ? self : cur.trim() + ":" + self;
                Settings.Secure.putString(c.getContentResolver(),
                        Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, next);
                changed = true;
            }
            int master = Settings.Secure.getInt(c.getContentResolver(),
                    Settings.Secure.ACCESSIBILITY_ENABLED, 0);
            if (master != 1) {
                Settings.Secure.putInt(c.getContentResolver(),
                        Settings.Secure.ACCESSIBILITY_ENABLED, 1);
                changed = true;
            }
        } catch (Throwable t) {
            long now = SystemClock.elapsedRealtime();
            if (forceLog || now - lastWriteLogAt > LOG_THROTTLE_MS) {
                lastWriteLogAt = now;
                Prefs.addLog(c, "无障碍保活：直接写回 Settings.Secure 失败（" + t + "）");
            }
            return false;
        }
        if (changed) {
            long now = SystemClock.elapsedRealtime();
            if (hyper) lastHyperOsWriteAt = now;
            if (forceLog || now - lastWriteLogAt > LOG_THROTTLE_MS) {
                lastWriteLogAt = now;
                Prefs.addLog(c, hyper
                        ? "无障碍保活：已在澎湃OS上尝试写回疾风无障碍，"
                        + "若随后被系统关闭会自动进入保护期"
                        : "无障碍保活：已通过 WRITE_SECURE_SETTINGS 把疾风无障碍补回启用状态");
            }
        }
        return changed;
    }

    public static boolean hasWrite(Context c) {
        try {
            return c.checkSelfPermission(PERM_WRITE_SECURE)
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable e) {
            return false;
        }
    }

    private static boolean containsOwner(String list, String pkg) {
        if (list == null) return false;
        for (String item : list.split(":")) {
            if (item.isEmpty()) continue;
            int slash = item.indexOf('/');
            String owner = slash > 0 ? item.substring(0, slash) : item;
            if (owner.equals(pkg)) return true;
        }
        return false;
    }

    private static void appendName(StringBuilder sb, String owner) {
        if (sb.indexOf(owner) >= 0) return;
        if (sb.length() > 0) sb.append("、");
        sb.append(owner);
    }
}
