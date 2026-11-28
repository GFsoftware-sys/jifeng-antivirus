package com.claire.guard.process

import android.content.Context
import com.claire.guard.Prefs
import com.claire.guard.ShizukuShell

/**
 * 执行策略：把「普通模式」与「隐藏模式」的差异收敛到一处，UI 只切换实现。
 *
 * 注意：隐藏模式只降低基于命令行/包名文本检测的拦截概率，
 * 不保证绝对不被检测（Binder 调用本身对系统端仍可见）。
 */
interface ExecutionStrategy {
    val displayName: String
    fun stop(c: Context, pkg: String, userId: Int): ActionResult
    fun freeze(c: Context, pkg: String, userId: Int): ActionResult
    fun uninstall(c: Context, pkg: String, userId: Int): ActionResult
}

/** 普通模式：沿用项目现有的 shell 通道（内置 Stellar 的 newProcess）。 */
class NormalStrategy : ExecutionStrategy {
    override val displayName = "普通模式"

    override fun stop(c: Context, pkg: String, userId: Int): ActionResult {
        if (pkg.isEmpty()) return ActionResult.Fail("目标包名为空")
        val out = ShizukuShell.exec(c, "am force-stop --user $userId $pkg")
        if (out != null) return ActionResult.Ok("已结束进程")
        // 通道不可用时用 Dhizuku 冻结兜底（冻结会同时结束目标进程）
        if (DhizukuActionExecutor.isReady(c)) {
            val r = DhizukuActionExecutor.freeze(c, pkg)
            if (r.success) {
                return ActionResult.Ok("内置特权不可用，已改用 Dhizuku 冻结并结束进程")
            }
        }
        return ActionResult.Fail(channelHint(c))
    }

    override fun freeze(c: Context, pkg: String, userId: Int): ActionResult {
        if (pkg.isEmpty()) return ActionResult.Fail("目标包名为空")
        val out = ShizukuShell.exec(c, "pm disable-user --user $userId $pkg")
        return if (out != null) ActionResult.Ok("已冻结") else ActionResult.Fail(channelHint(c))
    }

    override fun uninstall(c: Context, pkg: String, userId: Int): ActionResult {
        if (pkg.isEmpty()) return ActionResult.Fail("目标包名为空")
        val out = ShizukuShell.exec(c, "pm uninstall --user $userId $pkg")
        return if (out != null) ActionResult.Ok("已卸载") else ActionResult.Fail(channelHint(c))
    }

    /** 通道不可用时给出可执行的原因与下一步，而不是笼统的"无响应"。 */
    private fun channelHint(c: Context): String {
        val running = try {
            com.claire.guard.SetupGuideActivity.shizukuRunning()
        } catch (e: Throwable) {
            false
        }
        val granted = try {
            ShizukuShell.shizukuGranted()
        } catch (e: Throwable) {
            false
        }
        return when {
            !running -> "内置特权服务未启动：请到权限中心点「本机 ADB 5555 一键启动」"
            !granted -> "内置特权未授权：请到权限中心授予「内置 Stellar 特权」"
            else -> "通道执行失败：请到权限中心重启特权服务后重试"
        }
    }
}

/**
 * 隐藏模式：不使用任何 shell 命令字符串。
 *  - 停止进程：IActivityManager.forceStopPackage（Binder，经 server 转发）
 *  - 冻结：Dhizuku setApplicationHidden（Binder）
 *  - 卸载：Dhizuku DevicePolicyManager 卸载（Binder）
 * 包名只在 Binder 参数里出现一次，不进入命令行、日志与 Toast。
 */
class HiddenModeStrategy : ExecutionStrategy {
    override val displayName = "隐藏模式"

    override fun stop(c: Context, pkg: String, userId: Int): ActionResult {
        if (pkg.isEmpty()) return ActionResult.Fail("目标无效")
        return ShizukuActionExecutor.forceStop(pkg, userId)
    }

    override fun freeze(c: Context, pkg: String, userId: Int): ActionResult {
        if (pkg.isEmpty()) return ActionResult.Fail("目标无效")
        if (DhizukuActionExecutor.isReady(c)) {
            return DhizukuActionExecutor.freeze(c, pkg)
        }
        return ActionResult.Fail("隐藏模式需要 Dhizuku 授权才能冻结（不回退 shell）")
    }

    override fun uninstall(c: Context, pkg: String, userId: Int): ActionResult {
        if (pkg.isEmpty()) return ActionResult.Fail("目标无效")
        if (DhizukuActionExecutor.isReady(c)) {
            return DhizukuActionExecutor.uninstall(c, pkg)
        }
        return ActionResult.Fail("隐藏模式需要 Dhizuku 授权才能卸载（不回退 shell）")
    }
}

/**
 * 包名分段混淆：把包名编码为 XOR 后的 int 段，运行时再还原。
 *
 * 用途：需要给外部接口（例如日志脱敏、命令参数按段传递）提供包名时，
 * 源码里不出现完整包名常量、也不使用 base64（base64 特征明显易被规则命中）。
 */
internal object PkgObfuscator {
    private const val KEY = 0x5A

    fun encode(pkg: String): IntArray = IntArray(pkg.length) { i -> pkg[i].code xor KEY }

    fun decode(data: IntArray): String = buildString {
        for (v in data) append((v xor KEY).toChar())
    }

    /** 日志脱敏：只保留首尾各 2 字符 + 长度，便于排查又不暴露完整包名。 */
    fun mask(pkg: String): String {
        if (pkg.length <= 6) return "**"
        return pkg.take(2) + "***" + pkg.takeLast(2) + "(" + pkg.length + ")"
    }

    /** 记录动作结果时统一使用：不落完整包名。 */
    fun logAction(c: Context, action: String, pkg: String, result: ActionResult) {
        Prefs.addLog(
            c,
            "进程管理[" + action + "] " + mask(pkg) + " → " +
                    (if (result.success) "成功" else "失败") + "：" + result.text
        )
    }
}
