package com.claire.guard;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;

import java.util.List;

/**
 * 处置前通道预检（Preflight Check）。
 *
 * 在 {@link MonitorEngine} 执行任何卸载/冻结/强停之前调用，先确认：
 *  1. 目标包名下是否有活跃的 DeviceAdmin；
 *  2. 目标是否注册了监听 ACTION_PACKAGE_REMOVED 的静态广播接收器（卸载阻断）；
 *  3. Device Owner / Shizuku / XManager 插件三条通道是否可用。
 *
 * 结果作为独立状态返回；处置侧根据 canProceed() 与 recommendedPath() 选择路径，
 * 不在这里直接执行卸载。
 */
public final class PreflightCheck {

    private PreflightCheck() {
    }

    /** 预检结果基类；用静态子类模拟 sealed class。 */
    public static abstract class PreflightResult {
        public final boolean deviceOwnerAvailable;
        public final boolean shizukuAvailable;
        public final boolean xmanagerAvailable;

        PreflightResult(boolean deviceOwnerAvailable, boolean shizukuAvailable,
                        boolean xmanagerAvailable) {
            this.deviceOwnerAvailable = deviceOwnerAvailable;
            this.shizukuAvailable = shizukuAvailable;
            this.xmanagerAvailable = xmanagerAvailable;
        }

        /** 至少有一条免 root 通道可用。 */
        public boolean canProceed() {
            return deviceOwnerAvailable || shizukuAvailable || xmanagerAvailable;
        }

        public String recommendedPath() {
            if (deviceOwnerAvailable && this instanceof TargetIsDeviceAdminComponent) {
                return "Device Owner 可用：先移除目标管理员，再卸载";
            }
            if (deviceOwnerAvailable) return "Device Owner 可用：直接卸载";
            if (shizukuAvailable) return "Shizuku 可用：卸载，失败则冻结";
            if (xmanagerAvailable) return "XManager 插件可用：guard.sh 持久压制 + 循环强停";
            return "无可用通道：仅结束进程并提示人工处理";
        }

        public abstract String describe();
    }

    public static final class Clear extends PreflightResult {
        Clear(boolean doAvail, boolean szAvail, boolean xmAvail) {
            super(doAvail, szAvail, xmAvail);
        }

        @Override
        public String describe() {
            return "通过：目标无设备管理员/卸载阻断，三条通道均可用";
        }
    }

    public static final class TargetIsDeviceAdminComponent extends PreflightResult {
        public final String adminComponent;

        TargetIsDeviceAdminComponent(boolean doAvail, boolean szAvail, boolean xmAvail,
                                     String adminComponent) {
            super(doAvail, szAvail, xmAvail);
            this.adminComponent = adminComponent;
        }

        @Override
        public String describe() {
            return "目标持有活跃设备管理员：" + adminComponent;
        }
    }

    public static final class TargetHasUninstallBlockerReceivers extends PreflightResult {
        TargetHasUninstallBlockerReceivers(boolean doAvail, boolean szAvail, boolean xmAvail) {
            super(doAvail, szAvail, xmAvail);
        }

        @Override
        public String describe() {
            return "目标注册了 ACTION_PACKAGE_REMOVED 静态广播接收器（卸载阻断）";
        }
    }

    public static final class DeviceOwnerUnavailable extends PreflightResult {
        DeviceOwnerUnavailable(boolean doAvail, boolean szAvail, boolean xmAvail) {
            super(doAvail, szAvail, xmAvail);
        }

        @Override
        public String describe() {
            return "Device Owner 不可用（本应用未持有）";
        }
    }

    public static final class ShizukuUnavailable extends PreflightResult {
        ShizukuUnavailable(boolean doAvail, boolean szAvail, boolean xmAvail) {
            super(doAvail, szAvail, xmAvail);
        }

        @Override
        public String describe() {
            return "Shizuku 不可用（服务未存活或未授权）";
        }
    }

    public static final class XManagerPluginUnavailable extends PreflightResult {
        XManagerPluginUnavailable(boolean doAvail, boolean szAvail, boolean xmAvail) {
            super(doAvail, szAvail, xmAvail);
        }

        @Override
        public String describe() {
            return "XManager 插件不可用（guard.sh 不可执行）";
        }
    }

    /** 依次检查并返回第一个特殊状态；三条通道的可用性始终携带在结果里。 */
    public static PreflightResult check(Context c, String pkg) {
        boolean doAvailable = DhizukuGuard.isSelfDeviceOwner(c);
        boolean shizukuAvailable = ShizukuShell.ready();
        boolean xmanagerAvailable = AxeronBridge.isPluginActive(c);

        String admin = findActiveAdmin(c, pkg);
        if (admin != null) {
            return new TargetIsDeviceAdminComponent(doAvailable, shizukuAvailable,
                    xmanagerAvailable, admin);
        }
        if (hasRemovedReceiver(c, pkg)) {
            return new TargetHasUninstallBlockerReceivers(doAvailable, shizukuAvailable,
                    xmanagerAvailable);
        }
        if (!doAvailable) {
            return new DeviceOwnerUnavailable(doAvailable, shizukuAvailable, xmanagerAvailable);
        }
        if (!shizukuAvailable) {
            return new ShizukuUnavailable(doAvailable, shizukuAvailable, xmanagerAvailable);
        }
        if (!xmanagerAvailable) {
            return new XManagerPluginUnavailable(doAvailable, shizukuAvailable, xmanagerAvailable);
        }
        return new Clear(doAvailable, shizukuAvailable, xmanagerAvailable);
    }

    /** 移除目标包名下的活跃设备管理员；返回是否至少移除一个。 */
    public static boolean removeActiveAdmin(Context c, String component) {
        if (component == null || component.isEmpty()) return false;
        try {
            ComponentName cn = ComponentName.unflattenFromString(component);
            if (cn == null) return false;
            DevicePolicyManager dpm = (DevicePolicyManager)
                    c.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm == null) return false;
            dpm.removeActiveAdmin(cn);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static String findActiveAdmin(Context c, String pkg) {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager)
                    c.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm == null) return null;
            List<ComponentName> admins = dpm.getActiveAdmins();
            if (admins == null) return null;
            for (ComponentName cn : admins) {
                if (cn != null && pkg.equals(cn.getPackageName())) {
                    return cn.flattenToString();
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static boolean hasRemovedReceiver(Context c, String pkg) {
        try {
            PackageManager pm = c.getPackageManager();
            Intent withData = new Intent(Intent.ACTION_PACKAGE_REMOVED);
            withData.setPackage(pkg);
            withData.setData(Uri.parse("package:" + pkg));
            if (matches(pm, withData, pkg)) return true;
            Intent noData = new Intent(Intent.ACTION_PACKAGE_REMOVED);
            noData.setPackage(pkg);
            return matches(pm, noData, pkg);
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean matches(PackageManager pm, Intent intent, String pkg) {
        List<ResolveInfo> list = pm.queryBroadcastReceivers(intent, 0);
        if (list == null) return false;
        for (ResolveInfo ri : list) {
            if (ri != null && ri.activityInfo != null && pkg.equals(ri.activityInfo.packageName)) {
                return true;
            }
        }
        return false;
    }
}
