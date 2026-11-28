package com.claire.guard;

import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;

/**
 * 护盾自保护（内置设备管理员，无外部依赖）。
 *
 * 普通应用不 root、不装任何外部软件能拿到的最高权限就是设备管理员：
 * 激活后本应用在系统设置中「强行停止」与「卸载」按钮变灰——病毒无法用
 * 无障碍模拟点击关掉护盾，也拉不起"是否卸载"的系统确认。这是对抗
 * 持有无障碍的病毒反杀护盾（先杀毒再杀防护）的关键一道锁。
 *
 * 说明：此前删除的 AdminReceiver 是 Dhizuku 授权流程的组件；本类是
 * 疾风自用的独立实现，不依赖 Dhizuku，也不再引入其设置流程。
 */
public class ShieldAdminReceiver extends DeviceAdminReceiver {

    public static ComponentName who(Context c) {
        return new ComponentName(c, ShieldAdminReceiver.class);
    }

    /** 护盾自保护是否生效（设备管理员已激活）。 */
    public static boolean isActive(Context c) {
        DevicePolicyManager dpm = (DevicePolicyManager)
                c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        return dpm != null && dpm.isAdminActive(who(c));
    }

    /** 是否已禁止卸载疾风（普通设备管理员即可，不需要设备主人）。 */
    public static boolean isUninstallBlocked(Context c) {
        DevicePolicyManager dpm = (DevicePolicyManager)
                c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null || !isActive(c)) return false;
        try {
            return dpm.isUninstallBlocked(who(c), c.getPackageName());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 设备管理员封锁/解除自身卸载。系统设置里的「卸载」入口会直接变灰，
     * 「强行停止」也会变灰（管理员在位）。用户仍可在系统「设备管理应用」里
     * 手动停用管理员，这是系统留给用户的出口，不需要额外后门。
     */
    public static boolean setUninstallBlocked(Context c, boolean blocked) {
        DevicePolicyManager dpm = (DevicePolicyManager)
                c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if (dpm == null || !isActive(c)) {
            if (blocked) Prefs.addLog(c, "设备管理员防卸载：管理员未激活，无法封锁卸载");
            return false;
        }
        try {
            dpm.setUninstallBlocked(who(c), c.getPackageName(), blocked);
            boolean ok = dpm.isUninstallBlocked(who(c), c.getPackageName());
            if (ok == blocked) {
                Prefs.addLog(c, blocked
                        ? "设备管理员防卸载已生效：系统卸载入口已被封锁"
                        : "已解除设备管理员防卸载封锁");
            } else {
                Prefs.addLog(c, "设备管理员防卸载未生效（当前 ROM 拒绝该操作）");
            }
            return ok == blocked;
        } catch (Exception e) {
            Prefs.addLog(c, "设备管理员防卸载操作失败：" + e);
            return false;
        }
    }

    /**
     * 拉起系统激活对话框（NEW_TASK：可能从 Service 上下文发起）。
     * 系统安全边界要求用户手动点一次「激活」，无法静默——静默激活只可能
     * 属于 Device Owner（需 adb/root），不属于普通应用的合法能力。
     */
    public static void requestActivate(Context c) {
        try {
            Intent i = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
                    .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, who(c))
                    .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                            "激活后病毒将无法强行停止或卸载疾风反病毒（系统按钮变灰）。")
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            c.startActivity(i);
        } catch (Exception e) {
            Prefs.addLog(c, "护盾自保护：拉起设备管理员激活对话框失败（" + e.getMessage() + "）");
        }
    }

    @Override
    public void onEnabled(Context context, Intent intent) {
        // 用户刚手动激活：立刻禁止卸载自身，避免授权完仍是"可卸载"状态
        setUninstallBlocked(context, true);
        Prefs.addLog(context, "护盾自保护已生效：设备管理员激活，病毒无法强行停止/卸载疾风");
    }

    @Override
    public void onDisabled(Context context, Intent intent) {
        Prefs.addLog(context, "防护能力降级：设备管理员被解除，护盾恢复可被强行停止/卸载的状态");
    }
}
