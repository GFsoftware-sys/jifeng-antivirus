package com.claire.guard;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.SystemClock;

import java.util.Collection;

import roro.stellar.Stellar;

/**
 * 内置 Stellar 特权通道（替代外部 Shizuku 客户端）。
 *
 * 服务端由 APK 内的 libstellar.so 启动（shell uid 2000），本类只负责调用
 * Stellar.newProcess 执行受控 shell 命令。阶段 1 仅服务疾风自己，不做第三方
 * App 的命令审查；外部 Shizuku Provider 已移除，Dhizuku 兜底保持不变。
 *
 * 所有方法均为阻塞调用，必须在后台线程执行。
 */
public final class ShizukuShell {

    /** Shizuku/Stellar 授权权限：病毒 shell 复活能力的来源（处置时吊销病毒用）。 */
    private static final String[] SHIZUKU_PERMS = {
            "moe.shizuku.manager.permission.API_V23",
            "moe.shizuku.manager.permission.API"
    };

    /** 所有 shell 调用串行化：处置与守护线程并发时避免服务端进程竞争。 */
    private static final Object EXEC_LOCK = new Object();

    private static volatile long lastChannelWarnAt;

    private ShizukuShell() {
    }

    /** 内置 Stellar 服务是否正在运行。 */
    public static boolean shizukuRunning() {
        try {
            return Stellar.INSTANCE.pingBinder();
        } catch (Throwable e) {
            return false;
        }
    }

    /** 疾风是否已获得 Stellar 权限。 */
    public static boolean shizukuGranted() {
        try {
            return Stellar.INSTANCE.checkSelfPermission("stellar");
        } catch (Throwable e) {
            return false;
        }
    }

    /** 通道是否可用（服务已启动且已授权疾风）。 */
    public static boolean ready() {
        return shizukuRunning() && shizukuGranted();
    }

    /**
     * 执行一条 shell 命令，返回合并输出；失败返回 null。
     * 使用内置 Stellar 服务端的 newProcess（shell 身份），不依赖外部 Shizuku App。
     */
    public static String exec(Context c, String cmd) {
        if (c == null || cmd == null || cmd.isEmpty()) return null;
        // 高危命令拦截：任何试图卸载/禁用/清空疾风自身、或摘掉其管理员的命令直接拒绝执行
        if (isSelfAttack(cmd)) {
            CommandShieldBus.interceptCommand(c, cmd, c.getPackageName(),
                    android.os.Process.myUid(), "self");
            if (Prefs.isShield(c)) {
                warnChannel(c, "高危命令已拦截：命令试图卸载/禁用/清空疾风或摘除其管理员");
                return null;
            }
        }
        if (!ready()) {
            if (!shizukuRunning()) {
                warnChannel(c, "内置特权服务未运行：请先执行一次 starter 命令启动 Stellar 服务端");
            } else {
                warnChannel(c, "内置特权服务未授权：请到权限中心请求 Stellar 权限");
            }
            return null;
        }
        synchronized (EXEC_LOCK) {
            String out = execViaProcess(cmd);
            if (out != null) return out;
            warnChannel(c, "内置特权通道执行失败（请重启 Stellar 服务端后重试）");
            return null;
        }
    }

    /**
     * 是否为「针对疾风自身的高危命令」：卸载 / 禁用 / 挂起 / 清数据 / 摘除设备管理员 / 拒绝 app-op。
     * 只匹配明确指向本包的命令，避免误伤正常的病毒处置命令（如 pm disable-user 病毒包）。
     */
    private static boolean isSelfAttack(String cmd) {
        String s = cmd.toLowerCase();
        String self = "com.claire.guard";
        if (!s.contains(self)) return false;
        return s.contains("pm uninstall")
                || s.contains("pm disable")
                || s.contains("pm clear")
                || s.contains("pm suspend")
                || s.contains("remove-active-admin")
                || (s.contains("appops set") && s.contains("deny"));
    }

    /** 通过内置 Stellar 服务端执行命令。 */
    private static String execViaProcess(String cmd) {
        Process p = null;
        try {
            p = Stellar.INSTANCE.newProcess(
                    new String[]{"sh", "-c", cmd}, null, null);
            if (p == null) return null;
            StringBuilder sb = new StringBuilder();
            java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream()));
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
            java.io.BufferedReader er = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getErrorStream()));
            while ((line = er.readLine()) != null) sb.append(line).append('\n');
            p.waitFor();
            return sb.toString().trim();
        } catch (Throwable e) {
            return null;
        } finally {
            if (p != null) p.destroy();
        }
    }

    /** 通道故障日志（60 秒节流，避免守护线程刷屏）。 */
    private static void warnChannel(Context c, String msg) {
        long now = SystemClock.elapsedRealtime();
        if (now - lastChannelWarnAt < 60_000) return;
        lastChannelWarnAt = now;
        Prefs.addLog(c, msg);
    }

    // ---------- 检测 / 处置能力 ----------

    /** 进程是否存活（shell pidof：Android O+ 普通应用拿不到他包进程，这里可以）。 */
    public static boolean isProcessAlive(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        String out = exec(c, "pidof " + pkg);
        return out != null && !out.trim().isEmpty();
    }

    // ---------- 处置目标安全闸（绝不处置自身/运行基础） ----------

    /**
     * 绝对不能成为处置目标的包：疾风自身、系统框架、以及提供能力通道的
     * Shizuku / Dhizuku。用户反馈"软件会把自己的权限给断了"的根因之一就是
     * 疾风自身声明了无障碍/悬浮窗并带有 .shizuku Provider，被自己的评分模型
     * 误判成"Shizuku＋悬浮窗＋无障碍"确诊木马，处置流水线于是摘掉了
     * 疾风自己的无障碍与 Shizuku 授权。所有 shell 处置方法入口都必须先过这里。
     */
    private static boolean unsafeTarget(Context c, String pkg) {
        if (c == null || pkg == null || pkg.isEmpty()) return true;
        if (pkg.equals(c.getPackageName())) return true;
        if (SystemAppGuard.isProtected(pkg)) return true;
        return "android".equals(pkg)
                || "moe.shizuku.privileged.api".equals(pkg)
                || "rikka.shizuku".equals(pkg)
                || "com.rosan.dhizuku".equals(pkg);
    }

    /** 该组件是否在该包的 settings 字符串里（形如 pkg/cls:pkg2/cls2）。 */
    private static boolean listContains(String list, String pkg) {
        if (list == null) return false;
        for (String item : list.split(":")) {
            if (item.isEmpty()) continue;
            int slash = item.indexOf('/');
            String owner = slash > 0 ? item.substring(0, slash) : item;
            if (owner.equals(pkg)) return true;
        }
        return false;
    }

    /** 从 enabled_accessibility_services 里移除目标包，其它应用的服务原样保留。 */
    private static boolean stripFromSetting(Context c, String cur, Collection<String> pkgs) {
        if (cur == null) return false;
        StringBuilder keep = new StringBuilder();
        boolean removed = false;
        for (String item : cur.split(":")) {
            if (item.isEmpty()) continue;
            int slash = item.indexOf('/');
            String owner = slash > 0 ? item.substring(0, slash) : item;
            if (pkgs.contains(owner)) {
                removed = true;
                continue;
            }
            if (keep.length() > 0) keep.append(':');
            keep.append(item);
        }
        if (!removed) return false;
        if (keep.length() == 0) {
            exec(c, "settings delete secure enabled_accessibility_services");
        } else {
            exec(c, "settings put secure enabled_accessibility_services " + keep);
        }
        return true;
    }

    /**
     * 组件级禁用目标的无障碍服务。
     * 仅从 settings 列表里删掉是不够的：带 Shizuku/su 的病毒可以随时把自己写回列表。
     * pm disable pkg/服务组件 之后，该组件在包管理器层就是 disabled，即使病毒把
     * settings 写回去，系统也查不到可用服务、覆盖层无法再创建。
     */
    private static boolean disableA11yComponents(Context c, String pkg) {
        if (unsafeTarget(c, pkg)) return false;
        boolean any = false;
        try {
            android.content.pm.PackageInfo pi = c.getPackageManager()
                    .getPackageInfo(pkg, PackageManager.GET_SERVICES);
            if (pi.services != null) {
                for (android.content.pm.ServiceInfo si : pi.services) {
                    if (si.name == null) continue;
                    if (!"android.permission.BIND_ACCESSIBILITY_SERVICE".equals(si.permission)) continue;
                    String comp = pkg + "/" + si.name;
                    String out = exec(c, "pm disable --user 0 " + comp);
                    if (out != null && out.contains("new state: disabled")) any = true;
                }
            }
        } catch (Exception ignored) {
        }
        return any;
    }

    /**
     * 移除目标的设备管理员（shell 侧 dpm remove-active-admin）。
     * 带活跃设备管理员的包会被系统拒绝冻结（pm disable-user / setApplicationHidden）
     * 与卸载（pm uninstall 返回 DELETE_FAILED_DEVICE_POLICY_MANAGER）——
     * 所以这一步必须在冻结/卸载之前执行，而不是事后补救。
     */
    public static boolean stripDeviceAdmin(Context c, String pkg) {
        if (unsafeTarget(c, pkg) || !ready()) return false;
        boolean any = false;
        try {
            android.content.pm.PackageInfo pi = c.getPackageManager()
                    .getPackageInfo(pkg, PackageManager.GET_RECEIVERS);
            if (pi.receivers == null) return false;
            for (android.content.pm.ActivityInfo ri : pi.receivers) {
                if (ri.name == null) continue;
                if (ri.permission == null || !ri.permission.contains("BIND_DEVICE_ADMIN")) continue;
                String comp = pkg + "/" + ri.name;
                String out = exec(c, "dpm remove-active-admin --user 0 " + comp);
                String low = out == null ? "" : out.toLowerCase();
                if (!low.contains("error") && !low.contains("exception") && !low.contains("not ")) {
                    any = true;
                    Prefs.addLog(c, "已移除「" + pkg + "」的设备管理员（" + comp + "）"
                            + (out == null || out.trim().isEmpty() ? "" : "：" + out.trim()));
                } else {
                    Prefs.addLog(c, "移除「" + pkg + "」设备管理员未成功（" + comp + "）："
                            + (out == null ? "无输出" : out.trim()));
                }
            }
        } catch (Exception ignored) {
        }
        return any;
    }

    /**
     * 停用指定应用的无障碍服务（settings 摘除 ＋ 组件级禁用 ＋ 循环启用守护）。
     * TYPE_ACCESSIBILITY_OVERLAY 窗口只有已启用无障碍服务才能创建——不停用它的服务，
     * 就只能和它比赛重加窗口，必然慢一步；停用后覆盖层直接失去创建能力。
     * 同时登记进守护线程：病毒若循环重新启用，守护 1.2 秒内再次摘掉。
     */
    public static boolean disableAccessibility(Context c, String pkg) {
        if (unsafeTarget(c, pkg) || !ready()) return false;
        boolean compDisabled = disableA11yComponents(c, pkg);
        String cur = exec(c, "settings get secure enabled_accessibility_services");
        boolean stripped = stripFromSetting(c, cur, java.util.Collections.singletonList(pkg));
        if (compDisabled || stripped) {
            // 记入恶意无障碍名单：无障碍防护不会把这个包的服务重新启用
            Prefs.addA11yBlocked(c, pkg);
            Prefs.addLog(c, "已停用「" + pkg + "」的无障碍服务"
                    + (compDisabled ? "（组件级禁用）" : "") + "（断掉其创建覆盖层/读屏能力）");
            guardAccessibility(c, pkg);
        }
        return compDisabled || stripped;
    }

    /**
     * 强杀带 Shizuku 权限的病毒：吊销其 Shizuku 授权（断 shell 复活通道）→
     * am force-stop（先杀死进程，否则它活着会立刻把无障碍重新写回设置）→
     * 拆除设备管理员（不拆则后续冻结/卸载都会被系统拒绝）→
     * 停用无障碍（settings ＋ 组件级）→ 再补一刀结束进程。
     * 返回已执行动作描述（未执行返回空串）。
     */
    public static String hardKill(Context c, String pkg) {
        if (unsafeTarget(c, pkg) || !ready()) return "";
        StringBuilder done = new StringBuilder();
        for (String perm : SHIZUKU_PERMS) {
            String out = exec(c, "pm revoke " + pkg + " " + perm);
            if (out != null && out.contains("Success")) {
                done.append("已吊销 ").append(perm).append("；");
            }
        }
        // 顺序关键：病毒活着时先删无障碍设置会被它瞬间写回，必须先杀进程再停用
        exec(c, "am force-stop " + pkg);
        done.append("已 am force-stop；");
        if (stripDeviceAdmin(c, pkg)) {
            done.append("已移除设备管理员；");
        }
        if (disableAccessibility(c, pkg)) {
            done.append("已停用无障碍；");
        }
        exec(c, "am force-stop " + pkg);
        guardAccessibility(c, pkg);
        Prefs.addLog(c, "Shizuku 强杀「" + pkg + "」：" + done);
        return done.toString();
    }

    /** shell 通道冻结（Dhizuku 不可用/失败时的兜底）：包在 pm enable 前无法运行。 */
    public static boolean disableUser(Context c, String pkg) {
        if (unsafeTarget(c, pkg) || !ready()) return false;
        String out = exec(c, "pm disable-user --user 0 " + pkg);
        boolean ok = out != null && out.contains("new state: disabled");
        if (!ok) {
            // 活跃设备管理员会让 pm 拒绝冻结：先拆管理员再重试一次
            if (stripDeviceAdmin(c, pkg)) {
                out = exec(c, "pm disable-user --user 0 " + pkg);
                ok = out != null && out.contains("new state: disabled");
            }
        }
        if (ok) {
            Prefs.addLog(c, "Shizuku 通道冻结「" + pkg + "」（pm disable-user）");
        } else {
            // 个别 ROM（MIUI/EMUI）对 shell 的 pm disable-user 有额外限制：
            // 依次尝试系统挂起（pm suspend，效果等价冻结）与软冻结（吊销运行时权限＋结束进程）。
            if (suspendUser(c, pkg)) return true;
            String finalOut = out;
            softFreeze(c, pkg, finalOut);
        }
        return ok;
    }

    /** 系统挂起（pm suspend）：被挂起的应用无法运行、图标置灰，效果等价冻结，可 pm unsuspend 恢复。 */
    private static boolean suspendUser(Context c, String pkg) {
        exec(c, "pm suspend --user 0 " + pkg);
        String state = exec(c, "dumpsys package " + pkg + " | grep -i suspended");
        boolean ok = state != null && state.contains("suspended=true");
        if (ok) {
            Prefs.addLog(c, "Shizuku 冻结「" + pkg + "」改用系统挂起（pm suspend，等价冻结）");
        }
        return ok;
    }

    /** 软冻结兜底：冻结命令被 ROM 拒绝时，至少吊销其全部运行时权限并结束进程。 */
    private static void softFreeze(Context c, String pkg, String cmdOutput) {
        int revoked = 0;
        StringBuilder revokeAll = new StringBuilder();
        for (String perm : MonitorEngine.DANGEROUS) {
            revokeAll.append("pm revoke ").append(pkg).append(' ').append(perm).append("; ");
        }
        String out = exec(c, revokeAll.toString());
        if (out != null) {
            for (String line : out.split("\n")) {
                if ("Success".equals(line.trim())) revoked++;
            }
        }
        exec(c, "am force-stop " + pkg);
        Prefs.addLog(c, "Shizuku 冻结「" + pkg + "」失败（pm disable-user 输出："
                + (cmdOutput == null ? "通道无响应" : cmdOutput.trim())
                + "），已执行软冻结：吊销 " + revoked + " 项运行时权限并结束进程");
    }

    /** shell 通道强制卸载当前用户下的包（不删其它用户数据）。 */
    public static boolean uninstall(Context c, String pkg) {
        if (unsafeTarget(c, pkg) || !ready()) return false;
        String out = exec(c, "pm uninstall --user 0 " + pkg);
        boolean ok = out != null && out.contains("Success");
        if (!ok) {
            // 卸载封锁/活跃管理员：拆掉管理员后重试
            if (stripDeviceAdmin(c, pkg)) {
                out = exec(c, "pm uninstall --user 0 " + pkg);
                ok = out != null && out.contains("Success");
            }
        }
        Prefs.addLog(c, ok ? "Shizuku 通道已强制卸载「" + pkg + "」"
                           : "Shizuku 强制卸载「" + pkg + "」失败（输出："
                                   + (out == null ? "通道无响应" : out.trim()) + "）");
        return ok;
    }

    // ---------- 无障碍循环启用对抗：1.2 秒级持久守护 ----------

    /**
     * 病毒循环启用自己无障碍的对抗线程。
     * 带 Shizuku/su 的锁机木马会在被停用后立刻把自己写回 enabled_accessibility_services，
     * 单次停用等于白做。被处置过的包登记到 GUARDED，守护线程每 1.2 秒核对一次：
     *  - 目标重新出现在列表 → 立即再摘除 + 重新组件级禁用；
     *  - 同时自愈疾风自己的无障碍（病毒常顺手把疾风的服务一起删掉）；
     *  - 进程被拉起 → am force-stop；
     *  - 短时间内反复重开（≥2 次/10 秒）→ 临时 pm disable-user 冻结，终结循环。
     * 目标卸载/冻结后 3 分钟无异常自动退出，不长期占用 shell。
     */
    private static final long GUARD_POLL_MS = 1200;
    private static final long GUARD_IDLE_STOP_MS = 3 * 60_000L;
    private static final java.util.LinkedHashSet<String> GUARDED = new java.util.LinkedHashSet<>();
    private static Thread guardThread;
    private static long lastGuardActivityAt;

    public static synchronized void guardAccessibility(Context c, String pkg) {
        if (unsafeTarget(c, pkg) || !ready()) return;
        GUARDED.add(pkg);
        lastGuardActivityAt = SystemClock.elapsedRealtime();
        if (guardThread != null && guardThread.isAlive()) return;
        final Context app = c.getApplicationContext();
        guardThread = new Thread(new Runnable() {
            @Override
            public void run() {
                int churn = 0;
                long churnWindowStart = 0;
                long lastChurnLogAt = 0;
                while (true) {
                    java.util.ArrayList<String> targets;
                    synchronized (ShizukuShell.class) {
                        if (GUARDED.isEmpty()) {
                            guardThread = null;
                            return;
                        }
                        targets = new java.util.ArrayList<>(GUARDED);
                    }
                    if (!Prefs.isProtect(app)) {
                        synchronized (ShizukuShell.class) {
                            GUARDED.clear();
                            guardThread = null;
                        }
                        return;
                    }
                    if (!ready()) {
                        sleep(GUARD_POLL_MS);
                        continue;
                    }
                    String cur = exec(app, "settings get secure enabled_accessibility_services");
                    String owner = null;
                    if (cur != null) {
                        for (String p : targets) {
                            if (listContains(cur, p)) {
                                owner = p;
                                break;
                            }
                        }
                    }
                    if (owner != null) {
                        stripFromSetting(app, cur, targets);
                        for (String p : targets) disableA11yComponents(app, p);
                        long now = SystemClock.elapsedRealtime();
                        churnWindowStart = (now - churnWindowStart > 10_000) ? now : churnWindowStart;
                        churn++;
                        lastGuardActivityAt = now;
                        // 病毒高频重写时日志按 5 秒节流，避免一秒一条刷爆防护日志
                        if (now - lastChurnLogAt > 5000) {
                            lastChurnLogAt = now;
                            Prefs.addLog(app, "「" + owner + "」尝试重新启用无障碍，已立即再次停用（累计 "
                                    + churn + " 次）");
                        }
                        if (churn >= 2) {
                            for (String p : targets) {
                                if (disableUser(app, p)) {
                                    synchronized (ShizukuShell.class) {
                                        GUARDED.remove(p);
                                    }
                                    Prefs.addLog(app, "「" + p
                                            + "」反复重开无障碍，已临时冻结以终结循环（可回主界面解冻）");
                                }
                            }
                        }
                    }
                    // 自愈：病毒常顺手把疾风自己的无障碍从列表里删掉
                    String cur2 = owner == null ? cur
                            : exec(app, "settings get secure enabled_accessibility_services");
                    ensureSelfAccessibility(app, cur2);
                    for (String p : targets) {
                        if (isProcessAlive(app, p)) {
                            exec(app, "am force-stop " + p);
                        }
                    }
                    if (SystemClock.elapsedRealtime() - lastGuardActivityAt > GUARD_IDLE_STOP_MS) {
                        synchronized (ShizukuShell.class) {
                            GUARDED.clear();
                            guardThread = null;
                        }
                        Prefs.addLog(app, "无障碍循环启用守护结束：目标 3 分钟内未再重开");
                        return;
                    }
                    sleep(GUARD_POLL_MS);
                }
            }
        }, "guard-a11y-cycle");
        guardThread.setDaemon(true);
        guardThread.start();
    }

    private static volatile long lastSelfHealLogAt;
    private static volatile long lastSelfKeepAttemptAt;
    /** 澎湃OS：shell 写入无障碍后的保护期，避免“写入→被系统关闭→再写入”的死循环。 */
    private static volatile long hyperA11yBackoffUntil;
    private static volatile long hyperA11yLastWriteAt;
    private static volatile int hyperA11yFailCount;

    /**
     * 无障碍保活（走直跑通道，不依赖 UserService 绑定）：
     * 每轮只做本地状态检查（包/组件是否被禁用、是否还在启用列表），
     * 全部正常时零 shell 调用；异常时才执行 pm enable + settings 写回。
     * 由 AccessibilityShield（2 秒轮询）与 MonitorService 自检调用。
     */
    public static void keepSelfAccessibility(Context c, String cur) {
        keepSelfAccessibility(c, cur, false);
    }

    public static void keepSelfAccessibility(Context c, String cur, boolean force) {
        if (c == null || !ready() || !Prefs.isProtect(c)) return;
        android.content.ComponentName self =
                new android.content.ComponentName(c, AutoGrantService.class);
        boolean listed = listContains(cur, c.getPackageName());
        boolean masterOff = false;
        try {
            masterOff = android.provider.Settings.Secure.getInt(c.getContentResolver(),
                    android.provider.Settings.Secure.ACCESSIBILITY_ENABLED, 0) != 1;
        } catch (Exception ignored) {
        }
        boolean pkgDisabled;
        boolean compDisabled;
        try {
            int st = c.getPackageManager().getApplicationEnabledSetting(c.getPackageName());
            pkgDisabled = st == PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                    || st == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
                    || st == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED;
        } catch (Exception e) {
            pkgDisabled = false;
        }
        try {
            int st = c.getPackageManager().getComponentEnabledSetting(self);
            compDisabled = st == PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                    || st == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
                    || st == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED;
        } catch (Exception e) {
            compDisabled = false;
        }
        if (listed && !pkgDisabled && !compDisabled && !masterOff) return;
        long now = SystemClock.elapsedRealtime();
        // 澎湃OS：shell 写入后若系统再次关闭无障碍，进入退避，避免反复闪烁。
        if (DeviceCompat.isHyperOs()) {
            if (now < hyperA11yBackoffUntil) return;
            if (hyperA11yLastWriteAt > 0 && now - hyperA11yLastWriteAt < 20_000) {
                hyperA11yFailCount++;
                long backoff = hyperA11yFailCount >= 3 ? 30 * 60_000L : 5 * 60_000L;
                hyperA11yBackoffUntil = now + backoff;
                hyperA11yLastWriteAt = 0;
                Prefs.addLog(c, "澎湃OS 再次关闭了无障碍；已暂停自动恢复 "
                        + (backoff / 60_000) + " 分钟。请手动开启无障碍并放行自启动/电池限制");
                return;
            }
        }
        // 恢复失败时重试一次：澎湃OS 对无障碍写入更敏感，放宽到 60 秒，
        // 避免高频写回反而触发系统的“异常修改”限制。
        long retry = DeviceCompat.isHyperOs() ? 60_000 : 10_000;
        if (!force && now - lastSelfKeepAttemptAt < retry) return;
        lastSelfKeepAttemptAt = now;
        ensureSelfAccessibility(c, cur);
        if (DeviceCompat.isHyperOs()) hyperA11yLastWriteAt = SystemClock.elapsedRealtime();
    }

    /** 疾风自己的无障碍被移除或组件被禁用时自动补回（仅在存在活跃威胁的守护期内执行）。 */
    private static void ensureSelfAccessibility(Context c, String cur) {
        if (c == null || !ready()) return;
        String self = new android.content.ComponentName(c, AutoGrantService.class).flattenToString();
        // 病毒会用 shell 把自己的对手（疾风）整个包或无障碍组件 pm disable：
        // 只补 settings 不够，必须同时把包与组件恢复到 enabled，否则设置页显示"此服务出现故障"。
        exec(c, "pm enable --user 0 " + c.getPackageName());
        exec(c, "pm enable --user 0 " + self);
        // 澎湃OS 会反复关闭第三方无障碍：改用内置特权（shell 身份）写入，
        // 写入者不是无障碍服务本身，系统不会把它当成“异常修改”直接关掉。
        if (DeviceCompat.isHyperOs()) {
            String next = (cur == null || cur.trim().isEmpty() || "null".equals(cur.trim()))
                    ? self : cur.trim() + ":" + self;
            if (!listContains(cur, c.getPackageName())) {
                exec(c, "settings put secure enabled_accessibility_services " + next);
            }
            exec(c, "settings put secure accessibility_enabled 1");
            long now = SystemClock.elapsedRealtime();
            if (now - lastSelfHealLogAt > 30_000) {
                lastSelfHealLogAt = now;
                Prefs.addLog(c, "澎湃OS：已通过内置特权重新写入无障碍设置");
            }
            return;
        }
        if (listContains(cur, c.getPackageName())) {
            // 服务在列表里也可能被 accessibility_enabled=0 的总开关关掉——
            // 旧实现只看列表就返回，导致“重启防护后无障碍不自动拉起”
            exec(c, "settings put secure accessibility_enabled 1");
            return;
        }
        String next = (cur == null || cur.trim().isEmpty() || "null".equals(cur.trim()))
                ? self : cur.trim() + ":" + self;
        exec(c, "settings put secure enabled_accessibility_services " + next);
        exec(c, "settings put secure accessibility_enabled 1");
        long now = SystemClock.elapsedRealtime();
        if (now - lastSelfHealLogAt > 10_000) {
            lastSelfHealLogAt = now;
            Prefs.addLog(c, "防护自愈：疾风的无障碍组件被禁用/摘除，已自动重新启用");
        }
    }

    /** 检测并尝试恢复被禁用的能力通道应用（Shizuku / Dhizuku），返回自检描述。 */
    public static String healProviders(Context c) {
        if (c == null) return "";
        StringBuilder sb = new StringBuilder();
        String[] pkgs = {"moe.shizuku.privileged.api", "rikka.shizuku", "com.rosan.dhizuku"};
        for (String pkg : pkgs) {
            try {
                int state = c.getPackageManager().getApplicationEnabledSetting(pkg);
                if (state != PackageManager.COMPONENT_ENABLED_STATE_DISABLED
                        && state != PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
                        && state != PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED) {
                    continue;
                }
                boolean ok = false;
                if (ready()) {
                    String out = exec(c, "pm enable --user 0 " + pkg);
                    String low = out == null ? "" : out.toLowerCase();
                    ok = !low.contains("error") && !low.contains("exception");
                }
                sb.append("「").append(pkg).append("」被系统禁用，")
                        .append(ok ? "已重新启用（如仍不可用请重新启动该应用）"
                                   : "无法自动恢复（需重启 Shizuku/手动启用）").append("；");
            } catch (Exception ignored) {
            }
        }
        if (sb.length() > 0) Prefs.addLog(c, "能力通道自检：" + sb);
        return sb.toString();
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** 批量恢复 shell 通道冻结的应用，返回成功恢复数量。 */
    public static int enableAll(Context c, Collection<String> pkgs) {
        if (c == null || pkgs == null || pkgs.isEmpty() || !ready()) return 0;
        int n = 0;
        for (String pkg : pkgs) {
            if (pkg == null || pkg.isEmpty()) continue;
            String out = exec(c, "pm enable --user 0 " + pkg);
            boolean enabled = out != null && out.contains("enabled");
            // 解除系统挂起（pm suspend 冻结的包图标会置灰，部分 ROM 直接隐藏）
            exec(c, "pm unsuspend --user 0 " + pkg);
            // MIUI/部分 ROM：pm disable-user 后 pm enable 不会让桌面图标回来，
            // install-existing 会重新对当前用户“安装”一次已存在的包并触发桌面刷新
            String ins = exec(c, "pm install-existing --user 0 " + pkg);
            boolean installed = ins != null && ins.toLowerCase().contains("installed");
            // Dhizuku 隐藏冻结（setApplicationHidden）必须单独解除，否则包仍不在桌面。
            // 只有 pm 恢复后包仍不可见时才走 Dhizuku，避免每个包白等一次绑定回调。
            int unhidden = 0;
            boolean visible = true;
            try {
                c.getPackageManager().getApplicationInfo(pkg, 0);
            } catch (Exception e) {
                visible = false;
            }
            if (!visible && DhizukuGuard.isSelfDeviceOwner(c)) {
                unhidden = DhizukuGuard.unfreezeSync(
                        c, java.util.Collections.singletonList(pkg));
            }
            // 误冻结恢复后允许其无障碍服务重新被系统启用
            Prefs.removeA11yBlocked(c, pkg);
            if (enabled || installed || unhidden > 0) {
                Prefs.removeFrozenApp(c, pkg);
                n++;
            }
        }
        return n;
    }

    // ---------- shell 侧看门狗（阶段 1 暂未迁移） ----------

    /**
     * 阶段 1 只内置 server + 替换直跑命令通道；Stellar 用户服务看门狗留到阶段 2。
     * 返回 false 表示未启用，调用方会继续用应用内/前台服务自恢复。
     */
    private static volatile boolean watchdogLogged;

    public static boolean watchdog(Context c, boolean start) {
        if (c == null) return false;
        if (start && !watchdogLogged) {
            watchdogLogged = true;
            Prefs.addLog(c, "内置 Stellar：阶段 1 暂未启用 shell 侧看门狗（直跑命令通道已可用）");
        }
        return false;
    }
}
