package com.claire.guard.process

import android.os.IBinder
import com.claire.guard.ShizukuShell
import roro.stellar.Stellar
import roro.stellar.StellarBinderWrapper
import java.lang.reflect.InvocationTargetException

/**
 * Shizuku 形态的 Binder 执行器（内置 Stellar 提供 shell 身份）。
 *
 * 关键点：App 进程没有 FORCE_STOP_PACKAGES 权限，所以不能直接调
 * IActivityManager。这里取 server 侧的 activity binder，再用 StellarBinderWrapper
 * 把 transact 转发到 server 进程（shell uid）执行，全程不产生 shell 命令字符串。
 *
 * 兼容性：forceStopPackage(String, int) 从 API 26 到 36 签名一致，
 * 若个别 ROM 改名/移除，反射失败会返回明确原因而不崩溃。
 */
object ShizukuActionExecutor {

    /** 结束目标包的所有进程。 */
    fun forceStop(pkg: String, userId: Int): ActionResult {
        if (!ShizukuShell.ready()) {
            return ActionResult.Fail("内置特权未就绪，请到权限中心启动服务并授权")
        }
        return try {
            val binder: IBinder = Stellar.getSystemService("activity")
                ?: return ActionResult.Fail("无法获取 activity 服务（服务端未就绪）")
            val stub = Class.forName("android.app.IActivityManager\$Stub")
            val asInterface = stub.getMethod("asInterface", IBinder::class.java)
            val am = asInterface.invoke(null, StellarBinderWrapper(binder))
                ?: return ActionResult.Fail("IActivityManager 绑定失败")
            val method = am.javaClass.getMethod(
                "forceStopPackage",
                String::class.java,
                Int::class.javaPrimitiveType
            )
            method.invoke(am, pkg, userId)
            ActionResult.Ok("已结束进程")
        } catch (e: InvocationTargetException) {
            val cause = e.cause
            ActionResult.Fail("结束进程失败：" + (cause?.javaClass?.simpleName ?: "未知错误"))
        } catch (e: SecurityException) {
            ActionResult.Fail("结束进程被拒绝：Binder 权限不足（请确认特权已授权）")
        } catch (e: Throwable) {
            ActionResult.Fail("结束进程失败：" + e.javaClass.simpleName)
        }
    }
}
