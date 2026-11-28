package com.claire.guard;

import android.content.Context;
import android.os.SystemClock;

import java.util.ArrayList;
import java.util.List;

/**
 * 系统核心应用硬保护：不提供开关，随实时防护开启而生效。
 *
 * 有些病毒会先用 shell/设备主人权限把「设置」等系统应用冻结（pm disable-user /
 * setApplicationHidden）或卸载掉，让用户失去恢复入口。这里做两件事：
 *  1) 处置目标闸门：这些包永远不允许被疾风自己冻结/停用/卸载；
 *  2) 持续自愈：实时防护开启期间每 30 秒检查一次，发现被停用/挂起/卸载就恢复。
 *
 * 列表按用户要求把「设置」放在首位。
 */
public final class SystemAppGuard {

    /** 受保护的系统核心包（按重要性排序，设置第一）。 */
    private static final String[] PROTECTED = {
            "com.android.settings",                    // 设置
            "com.android.systemui",                    // 状态栏/导航栏/系统界面
            "com.android.packageinstaller",            // 安装器（AOSP）
            "com.google.android.packageinstaller",     // 安装器（Google）
            "com.android.permissioncontroller",        // 权限控制器（AOSP）
            "com.google.android.permissioncontroller", // 权限控制器（Google）
            "com.android.launcher3",                   // 桌面（AOSP）
            "com.google.android.apps.nexuslauncher",   // 桌面（Pixel）
            "com.android.documentsui",                 // 文件选择器
            "com.android.providers.media.module",      // 媒体库（Android 10+）
            "com.android.providers.downloads"          // 下载管理
    };

    private static final long CHECK_INTERVAL_MS = 30_000L;

    private static volatile long lastCheckAt;
    private static volatile boolean checking;

    private SystemAppGuard() {
    }

    /** 该包是否属于系统核心保护名单。 */
    public static boolean isProtected(String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        for (String p : PROTECTED) {
            if (p.equals(pkg)) return true;
        }
        return false;
    }

    /** 从待处置列表里剔除受保护的系统核心包。 */
    public static List<String> filterAllowed(List<String> pkgs) {
        if (pkgs == null) return new ArrayList<>();
        List<String> out = new ArrayList<>();
        for (String p : pkgs) {
            if (!isProtected(p)) out.add(p);
        }
        return out;
    }

    /** 节流触发自愈检查；只依赖 Shizuku/Stellar 通道（没有通道无法恢复）。 */
    public static void ensure(Context c) {
        if (c == null || !Prefs.isProtect(c)) return;
        if (!ShizukuShell.ready()) return;
        long now = SystemClock.elapsedRealtime();
        if (checking || now - lastCheckAt < CHECK_INTERVAL_MS) return;
        lastCheckAt = now;
        checking = true;
        final Context app = c.getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    checkAndRestore(app);
                } finally {
                    checking = false;
                }
            }
        }, "system-app-guard").start();
    }

    /** 立即检查一次（开启实时防护时用），不等节流窗口。 */
    public static void ensureNow(Context c) {
        lastCheckAt = 0;
        ensure(c);
    }

    /**
     * 逐项检查：被停用 → pm enable；被挂起 → pm unsuspend；
     * 被卸载（当前用户）→ pm install-existing / pm unhide。
     * 全部通过 shell 执行，普通应用无法恢复这些系统状态。
     */
    private static void checkAndRestore(Context c) {
        String installed = ShizukuShell.exec(c, "pm list packages");
        String installedWithUninstalled = ShizukuShell.exec(c, "pm list packages -u");
        String disabled = ShizukuShell.exec(c, "pm list packages -d");
        if (installed == null || installedWithUninstalled == null) return;

        for (String pkg : PROTECTED) {
            if (!containsPkg(installedWithUninstalled, pkg)) continue; // 设备上没有这个包

            if (containsPkg(disabled, pkg)) {
                ShizukuShell.exec(c, "pm enable --user 0 " + pkg);
                Prefs.addLog(c, "系统核心保护：已重新启用「" + pkg + "」");
            }

            try {
                android.content.pm.PackageManager pm = c.getPackageManager();
                if (pm.isPackageSuspended(pkg)) {
                    ShizukuShell.exec(c, "pm unsuspend --user 0 " + pkg);
                    Prefs.addLog(c, "系统核心保护：已解除「" + pkg + "」的挂起状态");
                }
            } catch (Throwable ignored) {
            }

            if (!containsPkg(installed, pkg)) {
                // 被卸载（仅当前用户）：先恢复已安装状态，隐藏的情况再试 unhide
                ShizukuShell.exec(c, "pm install-existing --user 0 " + pkg);
                String after = ShizukuShell.exec(c, "pm list packages " + pkg);
                if (!containsPkg(after, pkg)) {
                    ShizukuShell.exec(c, "pm unhide " + pkg);
                }
                Prefs.addLog(c, "系统核心保护：已恢复被卸载的「" + pkg + "」");
            }
        }
    }

    private static boolean containsPkg(String list, String pkg) {
        if (list == null) return false;
        String needle = "package:" + pkg;
        for (String line : list.split("\n")) {
            if (line.trim().equals(needle)) return true;
        }
        return false;
    }
}
