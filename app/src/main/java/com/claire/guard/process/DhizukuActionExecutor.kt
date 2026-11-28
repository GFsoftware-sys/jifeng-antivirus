package com.claire.guard.process

import android.content.Context
import com.claire.guard.DhizukuGuard
import com.claire.guard.MonitorEngine
import com.claire.guard.Prefs

/**
 * Dhizuku（Device Owner）执行器：冻结 / 卸载全部走 DevicePolicyManager Binder，
 * 不经过 shell，也不会把包名拼进任何命令字符串。
 *
 * Dhizuku SDK 不提供 force-stop 能力，强行停止由 ProcessActionController
 * 明确降级到 Shizuku Binder，并在 UI 提示，不伪造能力。
 */
object DhizukuActionExecutor {

    fun isReady(c: Context): Boolean = try {
        DhizukuGuard.isSelfDeviceOwner(c)
    } catch (e: Throwable) {
        false
    }

    /** 隐藏应用（等价于冻结：系统会同时结束其进程）。 */
    fun freeze(c: Context, pkg: String): ActionResult {
        if (!isReady(c)) return ActionResult.Fail("内置设备所有者未激活，请到权限中心申请")
        val changed = try {
            DhizukuGuard.freezeSync(c, listOf(pkg))
        } catch (e: Throwable) {
            Prefs.addLog(c, "进程管理：冻结失败（" + e.javaClass.simpleName + "）")
            return ActionResult.Fail("冻结失败：" + e.javaClass.simpleName)
        }
        return if (changed > 0) ActionResult.Ok("已冻结（进程已结束）")
        else ActionResult.Fail("冻结未生效：目标可能受设备策略保护")
    }

    /** 通过内置设备所有者强制卸载（撤销卸载封锁后执行）。 */
    fun uninstall(c: Context, pkg: String): ActionResult {
        if (!isReady(c)) return ActionResult.Fail("内置设备所有者未激活，请到权限中心申请")
        val ok = try {
            DhizukuGuard.uninstallSync(c, pkg)
        } catch (e: Throwable) {
            Prefs.addLog(c, "进程管理：卸载失败（" + e.javaClass.simpleName + "）")
            return ActionResult.Fail("卸载失败：" + e.javaClass.simpleName)
        }
        return if (ok) ActionResult.Ok("已卸载")
        else ActionResult.Fail("卸载未生效：目标可能是系统应用或受保护")
    }
}
