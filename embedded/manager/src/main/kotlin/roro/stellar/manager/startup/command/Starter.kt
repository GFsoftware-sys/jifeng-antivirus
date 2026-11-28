package roro.stellar.manager.startup.command

import roro.stellar.manager.StellarSettings
import java.io.File

object Starter {

    // 内置模式下没有 StellarApplication：统一从 StellarSettings 取全局 Context
    private val appContext get() = StellarSettings.getContext()
            ?: error("StellarSettings 未初始化，请先在 Application.onCreate 调用 initialize")

    private val starterFile get() = File(appContext.applicationInfo.nativeLibraryDir, "libstellar.so")

    val userCommand: String
        get() = starterFile.absolutePath

    val adbCommand: String
        get() = "adb shell $userCommand"

    val internalCommand: String
        get() {
            val baseCommand = "$userCommand --apk=${appContext.applicationInfo.sourceDir}"
            val dropPrivileges = StellarSettings.getPreferences()
                .getBoolean(StellarSettings.DROP_PRIVILEGES, false)
            return if (dropPrivileges) {
                "${Chid.path} 2000 $baseCommand"
            } else {
                baseCommand
            }
        }

    val wirelessDebuggingCommand: String
        get() {
            if (!StellarSettings.getPreferences().getBoolean(StellarSettings.WIRELESS_DEBUGGING_SU, false)) {
                return tmpCommand
            }
            val quotedCommand = tmpCommand.replace("'", "'\\\"'\\\"'")
            return "su -c '$quotedCommand' || $tmpCommand"
        }

    /**
     * 无线调试启动命令：先把 starter 复制到 /data/local/tmp 再执行。
     * 标准 Android 的 shell domain 无权直接执行 /data/app 下的 native 库，
     * 而 /data/local/tmp 下的可执行文件允许执行（与 Shizuku 做法一致）。
     */
    val tmpCommand: String
        get() {
            val tmp = "/data/local/tmp/stellar_starter"
            return "cp $userCommand $tmp && chmod 755 $tmp" +
                    " && $tmp --apk=${appContext.applicationInfo.sourceDir}"
        }
}
