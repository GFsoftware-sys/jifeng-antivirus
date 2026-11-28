package com.claire.guard.process

import android.graphics.drawable.Drawable

/** 单个进程条目。 */
data class ProcessEntry(
    val name: String,
    val pid: Int,
    val uid: Int,
    val foreground: Boolean
)

/** 按应用聚合后的进程视图数据。 */
data class AppProcessItem(
    val packageName: String,
    val label: String,
    val icon: Drawable?,
    val uid: Int,
    val userId: Int,
    val processes: List<ProcessEntry>,
    val isForeground: Boolean,
    val isSystem: Boolean,
    val operable: Boolean
)

/** 动作执行结果：统一携带成功/失败与原因，UI 只负责展示。 */
sealed class ActionResult {
    data class Ok(val message: String) : ActionResult()
    data class Fail(val reason: String) : ActionResult()

    val success: Boolean get() = this is Ok
    val text: String get() = when (this) {
        is Ok -> message
        is Fail -> reason
    }
}

/** 支持的三个动作。 */
enum class ProcessAction { STOP, UNINSTALL, FORCE_STOP }
