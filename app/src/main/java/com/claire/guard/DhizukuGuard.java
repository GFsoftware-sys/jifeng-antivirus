package com.claire.guard;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.SystemClock;

import java.util.List;

/**
 * 内置设备所有者（Device Owner）能力入口。
 *
 * <p>处置链路统一为「疾风自己就是设备所有者」：
 * 冻结 / 解冻 / 权限阻断 / 强删 / 防卸载全部由本进程直接调用
 * {@link DevicePolicyManager}，不再绑定 Dhizuku 用户服务。</p>
 *
 * <p>设备所有者不可用时明确返回失败，不做假成功；调用方按原链路继续
 * 尝试 Shizuku shell。</p>
 */
public final class DhizukuGuard {

    /** 周期自检节流：设备主人状态检查每 5 分钟最多一次。 */
    private static final long APPLY_THROTTLE_MS = 5 * 60_000L;

    private static volatile long lastApplyAt;

    public interface ResultListener {
        void onResult(boolean ok, String message);
    }

    private DhizukuGuard() {
    }

    /**
     * 疾风是否真的是设备所有者。
     * 不只看 isDeviceOwnerApp：同时校验管理员在位、设备主人组件确实是疾风，
     * 避免 ROM 状态残留导致 UI 显示"已开启"但实际没有权限。
     */
    public static boolean isSelfDeviceOwner(Context c) {
        if (c == null) return false;
        try {
            DevicePolicyManager dpm = (DevicePolicyManager)
                    c.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm == null || !dpm.isDeviceOwnerApp(c.getPackageName())) return false;
            if (!ShieldAdminReceiver.isActive(c)) return false;
            // getDeviceOwnerComponentOnAnyUser 是隐藏 API：能读到就再核对一次组件
            try {
                java.lang.reflect.Method m = DevicePolicyManager.class.getMethod(
                        "getDeviceOwnerComponentOnAnyUser");
                ComponentName owner = (ComponentName) m.invoke(dpm);
                if (owner != null && !owner.getPackageName().equals(c.getPackageName())) {
                    return false;
                }
            } catch (Throwable ignored) {
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 防卸载自保护是否生效：设备管理员已激活（卸载前必须先停用管理员）。 */
    public static boolean isProtected(Context c) {
        return ShieldAdminReceiver.isActive(c);
    }

    /** 周期自检（节流、静默）：设备所有者在位时补设卸载封锁。 */
    public static void ensureIfNeeded(Context c) {
        if (c == null) return;
        long now = SystemClock.elapsedRealtime();
        if (now - lastApplyAt < APPLY_THROTTLE_MS) return;
        lastApplyAt = now;
        apply(c, null);
    }

    /** 立即应用（高级设置/引导页的手动入口）：未激活时拉起系统设备管理员激活页。 */
    public static void applyNow(Context c, ResultListener listener) {
        if (c == null) return;
        lastApplyAt = SystemClock.elapsedRealtime();
        apply(c, listener);
    }

    private static void apply(Context c, ResultListener listener) {
        final Context app = c.getApplicationContext();
        if (!Prefs.isProtect(app)) {
            notifyResult(listener, false, "实时防护未开启，未应用防卸载自保护");
            return;
        }
        if (isSelfDeviceOwner(app)) {
            boolean blocked = ShieldAdminReceiver.setUninstallBlocked(app, true);
            Prefs.addLog(app, blocked
                    ? "设备所有者防卸载已生效：卸载/强停入口已被封锁"
                    : "设备所有者已激活，但当前 ROM 拒绝卸载封锁");
            notifyResult(listener, true, blocked
                    ? "设备所有者已激活，防卸载封锁已生效"
                    : "设备所有者已激活，但系统拒绝卸载封锁");
            return;
        }
        if (!ShieldAdminReceiver.isActive(app)) {
            if (listener != null) {
                Prefs.addLog(app, "防卸载自保护：设备管理员未激活，请在弹出的系统页面点「激活」");
                notifyResult(listener, false, "请手动激活设备管理员后生效");
                ShieldAdminReceiver.requestActivate(app);
            }
            return;
        }
        boolean blocked = ShieldAdminReceiver.setUninstallBlocked(app, true);
        notifyResult(listener, true,
                blocked ? "设备管理员已激活，系统卸载入口已封锁"
                        : "设备管理员已激活，卸载前必须先在系统设置停用管理员");
    }

    /** 关闭防护时解除设备管理员的卸载封锁（管理员本身保持激活，用户可自行在系统设置停用）。 */
    public static void release(Context c) {
        if (c == null) return;
        final Context app = c.getApplicationContext();
        if (ShieldAdminReceiver.isActive(app)) {
            ShieldAdminReceiver.setUninstallBlocked(app, false);
            Prefs.addLog(app, "已关闭防护：解除设备管理员的卸载封锁（管理员保持激活）");
        }
    }

    /**
     * 彻底解除防卸载：取消卸载封锁、清除设备所有者、停用设备管理员。
     * 供设置页的「允许卸载疾风」开关使用；解除后疾风可被正常卸载。
     */
    public static boolean releaseForUninstall(Context c) {
        if (c == null) return false;
        final Context app = c.getApplicationContext();
        DevicePolicyManager dpm = (DevicePolicyManager)
                app.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null) return false;
        boolean ok = true;
        try {
            dpm.setUninstallBlocked(ShieldAdminReceiver.who(app), app.getPackageName(), false);
        } catch (Throwable t) {
            ok = false;
        }
        if (isSelfDeviceOwner(app)) {
            try {
                dpm.clearDeviceOwnerApp(app.getPackageName());
            } catch (Throwable t) {
                ok = false;
            }
        }
        try {
            if (dpm.isAdminActive(ShieldAdminReceiver.who(app))) {
                dpm.removeActiveAdmin(ShieldAdminReceiver.who(app));
            }
        } catch (Throwable t) {
            ok = false;
        }
        boolean released = !isSelfDeviceOwner(app) && !ShieldAdminReceiver.isActive(app);
        Prefs.addLog(app, released
                ? "已解除防卸载保护：设备所有者/管理员与卸载封锁均已移除，疾风可被正常卸载"
                : "解除防卸载未完全成功，请到系统设置手动停用设备管理员/设备所有者");
        return ok && released;
    }

    /** 同步解除隐藏冻结（setApplicationHidden=false）。 */
    public static int unfreezeSync(Context c, List<String> pkgs) {
        if (c == null || pkgs == null || pkgs.isEmpty()) return 0;
        // 扩展模式：同步解除插件侧的持久压制，否则会被巡检重新压回去
        for (String p : pkgs) {
            AxeronBridge.release(c, p);
            Prefs.removePendingDispose(c, p);
        }
        if (!isSelfDeviceOwner(c)) return 0;
        DevicePolicyManager dpm = (DevicePolicyManager)
                c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null) return 0;
        int count = 0;
        for (String p : pkgs) {
            if (p == null || p.isEmpty() || p.equals(c.getPackageName())) continue;
            try {
                if (dpm.setApplicationHidden(ShieldAdminReceiver.who(c), p, false)) {
                    Prefs.removeFrozenApp(c, p);
                    count++;
                }
            } catch (Exception ignored) {
            }
        }
        return count;
    }

    // ---------- 处置：仅内置设备所有者 ----------

    /** 同步冻结（setApplicationHidden），返回实际隐藏数量。 */
    public static int freezeSync(Context c, List<String> pkgs) {
        if (c == null || pkgs == null || pkgs.isEmpty()) return 0;
        // 系统核心应用硬保护：设置/系统界面等永远不允许被冻结
        List<String> allowed = SystemAppGuard.filterAllowed(pkgs);
        if (allowed.isEmpty()) return 0;
        return selfOwnerFreeze(c, allowed);
    }

    /** 同步阻断运行时危险权限（setPermissionGrantState DENIED），返回生效数量。 */
    public static int denyDangerousPermissionsSync(Context c, String pkg) {
        if (c == null || pkg == null || pkg.isEmpty()) return 0;
        return selfOwnerDenyPermissions(c, pkg);
    }

    /** 疾风自己为设备主人时的直接隐藏冻结。 */
    private static int selfOwnerFreeze(Context c, List<String> pkgs) {
        if (!isSelfDeviceOwner(c)) return 0;
        DevicePolicyManager dpm = (DevicePolicyManager)
                c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null) return 0;
        int count = 0;
        for (String pkg : pkgs) {
            if (pkg == null || pkg.isEmpty() || pkg.equals(c.getPackageName())) continue;
            try {
                if (dpm.setApplicationHidden(ShieldAdminReceiver.who(c), pkg, true)) count++;
            } catch (Exception ignored) {
            }
        }
        return count;
    }

    /** 疾风自己为设备主人时的直接权限阻断。 */
    private static int selfOwnerDenyPermissions(Context c, String pkg) {
        if (!isSelfDeviceOwner(c)) return 0;
        DevicePolicyManager dpm = (DevicePolicyManager)
                c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null) return 0;
        int count = 0;
        for (String perm : MonitorEngine.DANGEROUS) {
            try {
                if (dpm.setPermissionGrantState(ShieldAdminReceiver.who(c), pkg, perm,
                        DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED)) {
                    count++;
                }
            } catch (Exception ignored) {
            }
        }
        return count;
    }

    /** 疾风自己为设备主人时的同步强制删除（uninstallPackageWithActiveAdmins 走反射）。 */
    private static boolean selfOwnerUninstall(Context c, String pkg) {
        if (!isSelfDeviceOwner(c)) return false;
        DevicePolicyManager dpm = (DevicePolicyManager)
                c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null) return false;
        try {
            dpm.setUninstallBlocked(ShieldAdminReceiver.who(c), pkg, false);
        } catch (Exception ignored) {
        }
        try {
            java.lang.reflect.Method m = DevicePolicyManager.class.getMethod(
                    "uninstallPackageWithActiveAdmins", ComponentName.class, String.class);
            m.invoke(dpm, ShieldAdminReceiver.who(c), pkg);
        } catch (Exception e) {
            return false;
        }
        // 反射调用没有返回值，必须核实包是否真的消失，避免假成功
        long deadline = SystemClock.elapsedRealtime() + 1200;
        while (SystemClock.elapsedRealtime() < deadline) {
            try {
                c.getPackageManager().getPackageInfo(pkg, 0);
            } catch (PackageManager.NameNotFoundException e) {
                return true;
            } catch (Exception ignored) {
            }
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    /** 同步强制删除（仅内置设备所有者通道），成功返回 true。 */
    public static boolean uninstallSync(Context c, String pkg) {
        if (c == null || pkg == null || pkg.isEmpty()) return false;
        // 系统核心应用硬保护：设置/系统界面等永远不允许被卸载
        if (SystemAppGuard.isProtected(pkg)) return false;
        return selfOwnerUninstall(c, pkg);
    }

    private static void notifyResult(ResultListener listener, boolean ok, String message) {
        if (listener != null) listener.onResult(ok, message);
    }
}
