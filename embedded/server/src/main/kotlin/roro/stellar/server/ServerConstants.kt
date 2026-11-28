package roro.stellar.server

object ServerConstants {
    const val MANAGER_APP_NOT_FOUND: Int = 50

    /** 内置模式下 manager 就是疾风自己（com.claire.guard），服务端把 Binder 投递到它。 */
    const val MANAGER_APPLICATION_ID: String = "com.claire.guard"

    const val REQUEST_PERMISSION_ACTION: String =
        "$MANAGER_APPLICATION_ID.intent.action.REQUEST_PERMISSION"

    const val BINDER_TRANSACTION_getApplications: Int = 10001
}