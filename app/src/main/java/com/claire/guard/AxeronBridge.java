package com.claire.guard;

import android.content.Context;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.Set;

/**
 * 扩展模式特权通道：App 写命令文件，AxManager 插件（shell 权限）执行并回写结果。
 *
 * <p>目录约定（都在 App 外部私有目录，shell 可读写、其他应用不可见）：
 * <ul>
 *   <li>{@code files/cmd/}：App 写入 {@code <时间戳>_<动作>.cmd}，内容 {@code 动作|包名}</li>
 *   <li>{@code files/result/}：插件执行后回写 {@code OK} / {@code FAIL:原因}</li>
 *   <li>{@code files/blacklist.txt}：黑名单快照，插件据此在新装应用命中时自动封堵</li>
 * </ul>
 * 插件不可用时所有方法静默返回 false，调用方按原链路继续处置。</p>
 */
public final class AxeronBridge {

    public static final String ACTION_KILL = "kill";
    public static final String ACTION_SUSPEND = "suspend";
    public static final String ACTION_UNSUSPEND = "unsuspend";
    public static final String ACTION_BLOCK = "block";
    /** 加入插件持久压制名单：先立即封堵，之后每轮巡检发现恢复就压回去。 */
    public static final String ACTION_PERSIST = "persist";
    /** 解除持久压制并恢复应用：enable + unsuspend + install-existing。 */
    public static final String ACTION_RELEASE = "release";
    /** 由插件执行 dpm set-device-owner，把疾风提升为设备所有者。 */
    public static final String ACTION_SET_DO = "setdo";
    /** 解除全部持久压制并恢复所有被压制的应用（关闭扩展模式时）。 */
    public static final String ACTION_RELEASE_ALL = "releaseall";
    public static final String ACTION_UNINSTALL = "uninstall";
    public static final String ACTION_RESTORE = "restore";

    private AxeronBridge() {
    }

    /** AxManager 已安装且插件目录可写时视为通道可用。 */
    public static boolean isPluginActive(Context c) {
        if (c == null) return false;
        if (!ExtensionMode.isAxManagerInstalled(c)) return false;
        File base = base(c);
        return base != null && base.isDirectory() && base.canWrite();
    }

    /** 下发一条特权命令（异步，插件 5 秒内执行）。 */
    public static boolean request(Context c, String action, String pkg) {
        if (c == null || action == null || pkg == null || pkg.isEmpty()) return false;
        if (!isPluginActive(c)) return false;
        File dir = new File(base(c), "cmd");
        if (!dir.isDirectory() && !dir.mkdirs()) return false;
        File out = new File(dir, System.currentTimeMillis() + "_" + action + ".cmd");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w.write(action + "|" + pkg + "\n");
            w.flush();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * 处置增强：插件可用时把目标应用加入特权持久压制名单——
     * 立即 disable-user（失败退 suspend）+ 强停 + 悬浮窗/后台/前台服务 app-op 拒绝
     * + 危险权限吊销，之后每轮巡检发现病毒自行恢复就重新压回去。
     *
     * <p>与原处置链路互补：原链路（Shizuku/Dhizuku）负责当下这一刀（含强删/隐藏），
     * 插件负责「之后一直按住」，且不依赖疾风进程存活。</p>
     */
    public static void enhanceCut(Context c, String pkg) {
        try {
            if (pkg == null || pkg.isEmpty()) return;
            if (!Prefs.isExtensionMode(c)) return;
            if (SystemAppGuard.isProtected(pkg)) return;
            if (request(c, ACTION_PERSIST, pkg)) {
                Prefs.addLog(c, "扩展模式：已交由插件持久压制 " + pkg);
            }
        } catch (Throwable ignored) {
        }
    }

    /** 关闭扩展模式时：让插件解除全部持久压制并恢复被压制的应用。 */
    public static void releaseAll(Context c) {
        try {
            if (c == null) return;
            request(c, ACTION_RELEASE_ALL, "all");
        } catch (Throwable ignored) {
        }
    }

    /** 解除插件持久压制并恢复应用（一键解冻/误判恢复时调用）。 */
    public static void release(Context c, String pkg) {
        try {
            if (pkg == null || pkg.isEmpty()) return;
            request(c, ACTION_RELEASE, pkg);
        } catch (Throwable ignored) {
        }
    }

    /**
     * 通过插件的 shell 终端申请设备所有者（dpm set-device-owner）。
     * 只有「未登录账号、未设置过设备所有者」的设备才会成功。
     *
     * @return {@code OK} 或 {@code FAIL:原因}
     */
    public static String requestDeviceOwner(Context c) {
        if (c == null) return "FAIL:no_context";
        String component = c.getPackageName() + "/com.claire.guard.ShieldAdminReceiver";
        return requestSync(c, ACTION_SET_DO, component, 9000);
    }

    /** 同步下发一条命令并等待插件回写结果（仅用于需要即时反馈的操作）。 */
    public static String requestSync(Context c, String action, String arg, long timeoutMs) {
        if (c == null || action == null || arg == null) return "FAIL:bad_args";
        if (!isPluginActive(c)) return "FAIL:plugin_inactive";
        File dir = new File(base(c), "cmd");
        if (!dir.isDirectory() && !dir.mkdirs()) return "FAIL:no_dir";
        String name = System.currentTimeMillis() + "_" + action;
        File out = new File(dir, name + ".cmd");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w.write(action + "|" + arg + "\n");
            w.flush();
        } catch (Throwable t) {
            return "FAIL:write";
        }
        File result = new File(new File(base(c), "result"), name + ".txt");
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (result.isFile()) {
                try (java.io.FileInputStream in = new java.io.FileInputStream(result)) {
                    byte[] buf = new byte[(int) Math.min(result.length(), 512)];
                    int n = in.read(buf);
                    if (n > 0) return new String(buf, 0, n, StandardCharsets.UTF_8).trim();
                } catch (Throwable ignored) {
                }
            }
            try {
                Thread.sleep(250);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return "FAIL:timeout";
    }

    /** 把当前黑名单快照写给插件，用于新装应用自动封堵。 */
    public static void syncBlacklist(Context c) {
        if (c == null) return;
        File base = base(c);
        if (base == null) return;
        if (!base.isDirectory() && !base.mkdirs()) return;
        File out = new File(base, "blacklist.txt");
        Set<String> list = Prefs.getBlacklist(c);
        StringBuilder sb = new StringBuilder();
        for (String p : list) {
            if (p != null && !p.isEmpty()) sb.append(p).append('\n');
        }
        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w.write(sb.toString());
            w.flush();
        } catch (Throwable ignored) {
        }
    }

    /**
     * 把插件的运行开关写给插件。
     * enabled 跟随主程序的「实时防护 + 扩展模式」，主程序关闭防护后插件不再
     * 保活、不再恢复无障碍/系统应用、不再做行为拦截。
     */
    public static void syncPluginConfig(Context c) {
        if (c == null) return;
        File base = base(c);
        if (base == null || (!base.isDirectory() && !base.mkdirs())) return;
        boolean enabled = Prefs.isProtect(c) && Prefs.isExtensionMode(c);
        StringBuilder sb = new StringBuilder();
        sb.append("ENABLED=").append(enabled ? 1 : 0).append('\n');
        sb.append("KILL_BEHAVIOR=").append(Prefs.isPluginBehaviorKill(c) ? 1 : 0).append('\n');
        sb.append("BEHAVIOR_THRESHOLD=5\n");
        sb.append("QUARANTINE_UPGRADE=").append(Prefs.isQuarantineUpgrade(c) ? 1 : 0).append('\n');
        sb.append("QUARANTINE_THRESHOLD=").append(Prefs.QUARANTINE_THRESHOLD).append('\n');
        sb.append("PROTECT_A11Y=").append(DeviceCompat.isHyperOs3() ? 0 : 1).append('\n');
        sb.append("PROTECT_SYSTEM=1\n");
        sb.append("KEEP_ALIVE=1\n");
        sb.append("REVIVE_INTERVAL=120\n");
        try (Writer w = new OutputStreamWriter(
                new FileOutputStream(new File(base, "plugin.conf")), StandardCharsets.UTF_8)) {
            w.write(sb.toString());
            w.flush();
        } catch (Throwable ignored) {
        }
        syncSuspects(c);
    }

    /**
     * 可疑应用名单：插件的行为拦截只允许处理这里面的包，
     * 避免「只要 30 秒内自启 5 次就封堵」误杀正常应用。
     */
    public static void syncSuspects(Context c) {
        if (c == null) return;
        File base = base(c);
        if (base == null || (!base.isDirectory() && !base.mkdirs())) return;
        StringBuilder sb = new StringBuilder();
        for (String p : Prefs.getPendingDispose(c)) {
            if (p != null && !p.isEmpty()) sb.append(p).append('\n');
        }
        try (Writer w = new OutputStreamWriter(
                new FileOutputStream(new File(base, "suspects.txt")), StandardCharsets.UTF_8)) {
            w.write(sb.toString());
            w.flush();
        } catch (Throwable ignored) {
        }
    }

    private static File base(Context c) {
        try {
            // 注意：/sdcard/Android/data/<包名>/files 在 Android 11+ 对 shell 进程不可访问
            // （FUSE 返回 Transport endpoint is not connected），/sdcard 根目录也不可 mkdir。
            // Android/media/<包名> 是官方允许跨应用共享的目录，shell 与 App 都能读写。
            File[] dirs = c.getExternalMediaDirs();
            if (dirs == null || dirs.length == 0 || dirs[0] == null) return null;
            File dir = new File(dirs[0], "jifeng");
            if (!dir.isDirectory()) dir.mkdirs();
            return dir;
        } catch (Throwable t) {
            return null;
        }
    }
}
