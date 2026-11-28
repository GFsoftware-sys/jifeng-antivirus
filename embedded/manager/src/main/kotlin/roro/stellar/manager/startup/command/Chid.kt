package roro.stellar.manager.startup.command

import roro.stellar.manager.StellarSettings
import java.io.File

object Chid {

    private val chidFile get() = File(
        StellarSettings.getContext()?.applicationInfo?.nativeLibraryDir
            ?: error("StellarSettings 未初始化"),
        "libchid.so"
    )

    val path: String
        get() = chidFile.absolutePath
}
