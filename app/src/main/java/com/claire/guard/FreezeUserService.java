package com.claire.guard;

import android.app.Service;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.IBinder;

import java.util.List;

/**
 * Dhizuku 用户服务：由 Dhizuku 进程实例化并运行，具备 Device Owner 身份，
 * 因此可以真正执行 setApplicationHidden（冻结/解冻）——与「雹」的 Dhizuku 禁用同一机制。
 * 通信走 FreezeBridge（手写 Binder，见其注释说明的 AIDL 编码 bug）。
 */
public class FreezeUserService extends Service {

    private final FreezeBridge.Executor executor = new FreezeBridge.Executor() {
        @Override
        public int setApplicationsHidden(ComponentName admin, List<String> packages, boolean hidden) {
            DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
            if (dpm == null || admin == null || packages == null) return 0;
            int count = 0;
            for (String pkg : packages) {
                if (pkg == null || pkg.isEmpty()) continue;
                try {
                    if (dpm.setApplicationHidden(admin, pkg, hidden)) count++;
                } catch (Exception ignored) {
                    // 单个应用失败（如系统应用）不影响其余
                }
            }
            return count;
        }

        /**
         * 设备主人强制删除：先解除防卸载封锁，再调用隐藏 API
         * {@code uninstallPackageWithActiveAdmins}（SDK 未公开，走反射）——
         * 病毒无法用"设备管理员不可卸载"挡住。
         */
        @Override
        public boolean uninstallPackage(ComponentName admin, String pkg) {
            DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
            if (dpm == null || admin == null || pkg == null || pkg.isEmpty()) return false;
            try {
                dpm.setUninstallBlocked(admin, pkg, false);
            } catch (Exception ignored) {
            }
            try {
                java.lang.reflect.Method m = DevicePolicyManager.class.getMethod(
                        "uninstallPackageWithActiveAdmins", ComponentName.class, String.class);
                m.invoke(dpm, admin, pkg);
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        /**
         * 设备主人防卸载封锁（setUninstallBlocked）：
         * 设备主人在位时，即使本应用自己的设备管理员激活不了（Dhizuku 激活路径的实测
         * 问题），也能从系统层禁止卸载——"应用仍可被卸载"由此闭环。
         */
        @Override
        public int setUninstallBlocked(ComponentName admin, List<String> packages, boolean blocked) {
            DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
            if (dpm == null || admin == null || packages == null) return 0;
            int count = 0;
            for (String pkg : packages) {
                if (pkg == null || pkg.isEmpty()) continue;
                try {
                    dpm.setUninstallBlocked(admin, pkg, blocked);
                    count++;
                } catch (Exception ignored) {
                    // 单个失败不影响其余
                }
            }
            return count;
        }

        /** 设备主人权限阻断：把运行时危险权限置为 DENIED（无需 shell，掉权限即不可恢复）。 */
        @Override
        public int setPermissionGrantState(ComponentName admin, String pkg, List<String> perms) {
            DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
            if (dpm == null || admin == null || pkg == null || pkg.isEmpty() || perms == null) return 0;
            int count = 0;
            for (String perm : perms) {
                if (perm == null || perm.isEmpty()) continue;
                try {
                    if (dpm.setPermissionGrantState(admin, pkg, perm,
                            DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED)) {
                        count++;
                    }
                } catch (Exception ignored) {
                }
            }
            return count;
        }

        /**
         * 设备主人激活设备管理员：系统设置里的"激活"对话框在设备主人存在时经常被拒绝，
         * 这里由 Dhizuku（设备主人）进程直接调用隐藏 API setActiveAdmin 补回疾风的管理员，
         * 激活后"强行停止/卸载"按钮即变灰。
         */
        @Override
        public boolean activateAdmin(ComponentName admin, ComponentName target) {
            DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
            if (dpm == null || admin == null || target == null) return false;
            try {
                if (dpm.isAdminActive(target)) return true;
                java.lang.reflect.Method m = DevicePolicyManager.class.getDeclaredMethod(
                        "setActiveAdmin", ComponentName.class, boolean.class, int.class);
                m.setAccessible(true);
                m.invoke(dpm, target, true, 0);
                return true;
            } catch (Exception e) {
                return false;
            }
        }
    };

    @Override
    public IBinder onBind(Intent intent) {
        return FreezeBridge.newServer(executor);
    }
}
