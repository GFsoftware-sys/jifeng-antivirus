package com.claire.guard.process

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors

/**
 * 动作编排：单线程串行执行，主线程只更新 UI。
 *
 * 统一顺序（需要冻结/卸载时先结束进程再执行，避免目标活着复活）：
 *   FORCE_STOP/UNINSTALL/FREEZE 之前先尝试 forceStop（隐藏模式下走 Binder）。
 */
class ProcessActionController(
    private val context: Context,
    private val callback: Callback
) {
    interface Callback {
        fun onStart(action: ProcessAction, item: AppProcessItem)
        fun onResult(action: ProcessAction, item: AppProcessItem, result: ActionResult)
    }

    /** 串行执行器：避免多个动作并发互相干扰。 */
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "process-action").apply { isDaemon = true }
    }
    private val main = Handler(Looper.getMainLooper())

    fun execute(action: ProcessAction, item: AppProcessItem, hiddenMode: Boolean) {
        if (!item.operable) {
            callback.onResult(action, item, ActionResult.Fail("系统核心应用受保护，不允许操作"))
            return
        }
        callback.onStart(action, item)
        val strategy: ExecutionStrategy = if (hiddenMode) HiddenModeStrategy() else NormalStrategy()

        worker.execute {
            var result: ActionResult
            try {
                result = runAction(strategy, action, item)
            } catch (e: Throwable) {
                result = ActionResult.Fail("执行异常：" + e.javaClass.simpleName)
            }

            // 记录动作类型与结果（隐藏模式不落完整包名）
            if (hiddenMode) {
                PkgObfuscator.logAction(context, action.name, item.packageName, result)
            } else {
                com.claire.guard.Prefs.addLog(
                    context,
                    "进程管理[" + action.name + "] " + item.label + " → " + result.text
                )
            }

            main.post { callback.onResult(action, item, result) }
        }
    }

    private fun runAction(
        strategy: ExecutionStrategy,
        action: ProcessAction,
        item: AppProcessItem
    ): ActionResult {
        val pkg = item.packageName
        val userId = item.userId

        return when (action) {
            ProcessAction.STOP -> strategy.stop(context, pkg, userId)

            ProcessAction.UNINSTALL -> {
                // 先结束进程，再卸载，避免目标进程在卸载前自我恢复
                strategy.stop(context, pkg, userId)
                strategy.uninstall(context, pkg, userId)
            }

            ProcessAction.FORCE_STOP -> {
                // Dhizuku 不提供 force-stop：明确降级到 Shizuku Binder
                val r = strategy.stop(context, pkg, userId)
                if (!r.success && !DhizukuActionExecutor.isReady(context)) {
                    ActionResult.Fail("Dhizuku 不支持 force-stop；Shizuku Binder 也不可用：" + r.text)
                } else if (r.success) {
                    ActionResult.Ok(r.text + "（Dhizuku 不支持 force-stop，已使用 Shizuku Binder）")
                } else {
                    r
                }
            }
        }
    }

    fun shutdown() {
        try {
            worker.shutdownNow()
        } catch (e: Throwable) {
        }
    }
}
