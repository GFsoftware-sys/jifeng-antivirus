package roro.stellar.manager.adb

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.RemoteInput
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import roro.stellar.manager.compat.BuildUtils.atLeast31
import roro.stellar.manager.compat.BuildUtils.atLeast34
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.lifecycle.Observer
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.launch
import roro.stellar.manager.R
import roro.stellar.manager.StellarSettings
import roro.stellar.manager.startup.worker.AdbStarter
import roro.stellar.manager.startup.command.Starter
import kotlin.getValue
import androidx.core.content.edit

@RequiresApi(Build.VERSION_CODES.R)
class AdbPairingService : Service() {

    companion object {

        const val notificationChannel = "adb_pairing"
        const val alertNotificationChannel = "adb_pairing_alert"

        private const val tag = "AdbPairingService"

        private const val notificationId = 1
        private const val alertNotificationId = 2
        private const val replyRequestId = 1
        private const val stopRequestId = 2
        private const val retryRequestId = 3
        private const val stopAndRetryRequestId = 4
        private const val startAction = "start"
        private const val stopAction = "stop"
        private const val stopAndRetryAction = "stop_and_retry"
        private const val replyAction = "reply"
        /** 直接携带端口 + 配对码发起配对：不依赖 mDNS/通知动作，避免用错旧端口。 */
        private const val pairCodeAction = "pair_code"
        /** LDPlayer 等模拟器只提供传统 ADB 5555 端口，没有 Android 11 的 TLS 配对。 */
        private const val localAdbAction = "local_adb"
        const val EXTRA_PAIR_CODE_PORT = "pair_port"
        const val EXTRA_PAIR_CODE_VALUE = "pair_code_value"
        const val EXTRA_LOCAL_ADB_PORT = "local_adb_port"
        private const val remoteInputResultKey = "paring_code"
        private const val portKey = "paring_port"

        /** 配对/启动结果广播：权限中心据此刷新「是否响应」。 */
        const val ACTION_PAIR_RESULT = "com.claire.guard.action.STELLAR_PAIR_RESULT"
        const val EXTRA_PAIR_SUCCESS = "success"

        @Volatile
        private var isRunning = false

        fun isPairingRunning(): Boolean = isRunning

        fun startIntent(context: Context): Intent =
            Intent(context, AdbPairingService::class.java).setAction(startAction)

        /** 手动配对入口：端口来自系统配对弹窗「IP 地址和端口」的后半段。 */
        fun pairWithCodeIntent(context: Context, port: Int, code: String): Intent =
            Intent(context, AdbPairingService::class.java).setAction(pairCodeAction)
                .putExtra(EXTRA_PAIR_CODE_PORT, port)
                .putExtra(EXTRA_PAIR_CODE_VALUE, code)

        /** 模拟器本机 ADB 入口（雷电默认 5555）：跳过 TLS 配对，直接认证后执行 starter。 */
        fun localAdbIntent(context: Context, port: Int): Intent =
            Intent(context, AdbPairingService::class.java).setAction(localAdbAction)
                .putExtra(EXTRA_LOCAL_ADB_PORT, port)

        private fun stopIntent(context: Context): Intent =
            Intent(context, AdbPairingService::class.java).setAction(stopAction)

        private fun stopAndRetryIntent(context: Context): Intent =
            Intent(context, AdbPairingService::class.java).setAction(stopAndRetryAction)

        private fun replyIntent(context: Context, port: Int): Intent =
            Intent(context, AdbPairingService::class.java).setAction(replyAction).putExtra(portKey, port)
    }

    private var adbMdns: AdbMdns? = null
    private val retryHandler = Handler(Looper.getMainLooper())
    private var discoveredPort: Int = -1
    /** 端口发现时刻：配对端口每次打开系统对话框都会变，过期后重连必然失败。 */
    private var discoveredAt: Long = 0

    private val observer = Observer<Int> { port ->
        Log.i(tag, "配对服务端口: $port")
        if (port <= 0) {
            return@Observer
        }

        discoveredPort = port
        discoveredAt = System.currentTimeMillis()

        val notification = createInputNotification(port)
        try {
            if (atLeast34) {
                startForeground(notificationId, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(notificationId, notification)
            }
            Log.i(tag, "已更新通知为输入配对码")
        } catch (e: Exception) {
            Log.e(tag, "更新通知失败", e)
            getSystemService(NotificationManager::class.java).notify(notificationId, notification)

            val alertNotification = Notification.Builder(this, alertNotificationChannel)
                .setSmallIcon(R.drawable.ic_stellar)
                .setContentTitle(getString(R.string.pairing_service_found))
                .setContentText(getString(R.string.enter_pairing_code))
                .addAction(buildReplyAction(port))
                .setAutoCancel(true)
                .build()
            getSystemService(NotificationManager::class.java).notify(alertNotificationId, alertNotification)
        }
    }

    private var started = false

    override fun onCreate() {
        super.onCreate()

        val notificationManager = getSystemService(NotificationManager::class.java)

        notificationManager.createNotificationChannel(
            NotificationChannel(
                notificationChannel,
                getString(R.string.wireless_debugging_pairing_channel),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                setSound(null, null)
                setShowBadge(false)
                setAllowBubbles(false)
            })

        notificationManager.createNotificationChannel(
            NotificationChannel(
                alertNotificationChannel,
                getString(R.string.pairing_alert_channel),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                setShowBadge(true)
                enableVibration(true)
            })
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notification = when (intent?.action) {
            startAction -> {
                onStart()
            }
            replyAction -> {
                val code = RemoteInput.getResultsFromIntent(intent)?.getCharSequence(remoteInputResultKey) ?: ""
                val port = intent.getIntExtra(portKey, -1)
                if (port != -1) {
                    onInput(code.toString(), port)
                } else {
                    onStart()
                }
            }
            pairCodeAction -> {
                val port = intent.getIntExtra(EXTRA_PAIR_CODE_PORT, -1)
                val code = intent.getStringExtra(EXTRA_PAIR_CODE_VALUE) ?: ""
                if (port in 1..65535 && code.isNotEmpty()) {
                    isRunning = true
                    stopSearch()
                    onInput(code, port)
                } else {
                    onStart()
                }
            }
            localAdbAction -> {
                val port = intent.getIntExtra(EXTRA_LOCAL_ADB_PORT, 5555)
                isRunning = true
                stopSearch()
                onLocalAdb(port)
            }
            stopAction -> {
                onStopSearch()
            }
            stopAndRetryAction -> {
                onStopAndRetry()
            }
            else -> {
                return START_NOT_STICKY
            }
        }
        try {
            if (atLeast34) {
                startForeground(notificationId, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(notificationId, notification)
            }
        } catch (e: Throwable) {
            Log.e(tag, "启动前台服务失败", e)

            if (atLeast31
                && e is ForegroundServiceStartNotAllowedException) {
                getSystemService(NotificationManager::class.java).notify(notificationId, notification)
            }
        }
        return START_REDELIVER_INTENT
    }

    private fun startSearch() {
        if (started) return
        started = true
        adbMdns = AdbMdns(
            this,
            AdbMdns.TLS_PAIRING,
            observer,
            onMaxRefresh = { onSearchMaxRefresh() }
        ).apply { start() }
    }

    private fun stopSearch() {
        if (!started) return
        started = false
        try {
            adbMdns?.stop()
        } catch (e: Exception) {
            Log.e(tag, "停止搜索失败", e)
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        isRunning = false
        retryHandler.removeCallbacksAndMessages(null)
        stopSearch()
        adbMdns?.destroy()
        adbMdns = null
        connectMdns?.destroy()
        connectMdns = null
    }

    private fun onStart(): Notification {
        if (isRunning && started) {
            Log.i(tag, "服务已在运行，忽略重复启动")
            return searchingNotification
        }
        isRunning = true
        startSearch()
        return searchingNotification
    }

    private fun onStopSearch(): Notification {
        stopSearch()
        return createManualInputNotification(discoveredPort)
    }

    private fun onStopAndRetry(): Notification {
        stopSearch()
        adbMdns?.destroy()
        adbMdns = null
        return onStart()
    }

    private fun onSearchMaxRefresh() {
        Log.i(tag, "搜索次数已达上限")
        stopSearch()
        val notification = createMaxRefreshNotification()
        try {
            if (atLeast34) {
                startForeground(notificationId, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(notificationId, notification)
            }
        } catch (e: Exception) {
            Log.e(tag, "更新前台通知失败", e)
            getSystemService(NotificationManager::class.java).notify(notificationId, notification)
        }
    }

    @OptIn(DelicateCoroutinesApi::class)
    private fun onInput(code: String, port: Int): Notification {
        if (port == -1) {
            return createManualInputNotification(-1)
        }
        // 配对端口每次打开系统对话框都会变：超过 90 秒基本已失效，
        // 直接重连只会让系统配对服务收到无效连接，先重新发现并提示用户重开对话框
        if (port == discoveredPort && System.currentTimeMillis() - discoveredAt > 90_000L) {
            Log.w(tag, "配对端口已过期（发现后 ${(System.currentTimeMillis() - discoveredAt) / 1000} 秒）")
            startSearch()
            return createManualInputNotification(-1)
        }

        GlobalScope.launch(Dispatchers.IO) {
            val key = try {
                AdbKey(PreferenceAdbKeyStore(StellarSettings.getPreferences()), "Stellar")
            } catch (e: Throwable) {
                e.printStackTrace()
                return@launch
            }

            var success = false
            var lastError: Throwable? = null
            if (!pairingInFlight.compareAndSet(false, true)) {
                Log.i(tag, "已有配对尝试进行中，忽略重复请求")
                return@launch
            }
            try {
                // 与 Stellar 上游一致：配对服务在本机回环上，直接用 127.0.0.1，
                // 不再猜测其它网卡地址（多地址尝试会让系统配对服务堆积无效连接）
                val result = runCatching {
                    AdbPairingClient("127.0.0.1", port, code, key).use { it.start() }
                }
                success = result.getOrDefault(false)
                lastError = result.exceptionOrNull()
                if (success) {
                    Log.i(tag, "配对成功（127.0.0.1:$port）")
                } else {
                    Log.w(tag, "配对失败（127.0.0.1:$port）：${lastError?.message ?: "返回 false"}")
                }
            } finally {
                pairingInFlight.set(false)
            }

            if (success) {
                handleResult(true)
            } else {
                Log.e(tag, "配对失败（端口 $port，码长度 ${code.length}）：${lastError?.message}", lastError)
                handleResult(false)
            }
        }

        return workingNotification
    }

    /**
     * 模拟器本机 ADB（雷电/夜神等默认 5555）：不走 Android 11 的 TLS 配对，
     * 直接连接 adbd 执行 starter。首次会弹系统「允许 USB 调试」授权框。
     */
    @OptIn(DelicateCoroutinesApi::class)
    private fun onLocalAdb(port: Int): Notification {
        GlobalScope.launch(Dispatchers.IO) {
            val key = try {
                AdbKey(PreferenceAdbKeyStore(StellarSettings.getPreferences()), "stellar")
            } catch (e: Throwable) {
                Log.e(tag, "生成本机 ADB 密钥失败", e)
                return@launch
            }

            var ok = false
            try {
                // 先杀掉可能残留的旧 stellar_server（覆盖安装后旧进程仍在跑旧代码），
                // 再启动新的；末尾 sleep 保持 ADB shell 会话 15 秒，避免雷电提前回收进程组。
                val cmd = "for p in \$(pidof stellar_server); do kill \$p; done; " +
                        "${Starter.internalCommand} >/dev/null 2>&1; sleep 15"
                AdbClient("127.0.0.1", port, key).use { client ->
                    client.connect()
                    client.shellCommand(cmd) { }
                    ok = true
                }
            } catch (e: Throwable) {
                Log.e(tag, "本机 ADB($port) 启动失败：${e.message}", e)
            }

            val ready = ok && AdbStarter.waitForBinder()
            Log.i(tag, "本机 ADB 启动结果: 命令成功=$ok, Binder就绪=$ready")

            sendBroadcast(Intent(ACTION_PAIR_RESULT)
                .setPackage(packageName)
                .putExtra(EXTRA_PAIR_SUCCESS, ready))

            retryHandler.post {
                isRunning = false
                try {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } catch (_: Throwable) {
                }
                stopSelf()
            }
        }
        return workingNotification
    }

    /** 同一时间只允许一个配对尝试：重复触发会让系统配对服务堆积挂起连接。 */
    private val pairingInFlight = java.util.concurrent.atomic.AtomicBoolean(false)

    private var connectMdns: AdbMdns? = null

    private fun handleResult(success: Boolean) {
        retryHandler.post {
            if (success) {
                Log.i(tag, "配对成功，开始搜索连接服务")
                stopSearch()

                val successNotification = Notification.Builder(this, notificationChannel)
                    .setSmallIcon(R.drawable.ic_stellar)
                    .setContentTitle(getString(R.string.pairing_success))
                    .setContentText(getString(R.string.searching_connect_service))
                    .setOngoing(true)
                    .build()

                try {
                    if (atLeast34) {
                        startForeground(notificationId, successNotification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                    } else {
                        startForeground(notificationId, successNotification)
                    }
                } catch (e: Exception) {
                    Log.e(tag, "更新前台通知失败", e)
                }

                searchConnectService()
            } else {
                val title = getString(R.string.pairing_failed_retrying)
                val text = getString(R.string.please_wait_auto_return)

                Log.i(tag, "配对失败，正在重试")

                val failureNotification = Notification.Builder(this, notificationChannel)
                    .setSmallIcon(R.drawable.ic_stellar)
                    .setContentTitle(title)
                    .setContentText(text)
                    .setOngoing(true)
                    .build()

                try {
                    if (atLeast34) {
                        startForeground(notificationId, failureNotification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                    } else {
                        startForeground(notificationId, failureNotification)
                    }
                } catch (e: Exception) {
                    Log.e(tag, "更新前台通知失败", e)
                }

                retryHandler.postDelayed({
                    val retryNotification = createManualInputNotification(discoveredPort)
                    try {
                        if (atLeast34) {
                            startForeground(notificationId, retryNotification,
                                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                        } else {
                            startForeground(notificationId, retryNotification)
                        }
                    } catch (e: Exception) {
                        Log.e(tag, "更新前台通知失败", e)
                    }
                }, 2000)
            }
        }
    }

    private fun searchConnectService() {
        val connectObserver = Observer<Int> { port ->
            Log.i(tag, "连接服务端口: $port")
            if (port <= 0) return@Observer

            connectMdns?.destroy()
            connectMdns = null

            onConnectServiceFound(port)
        }

        connectMdns = AdbMdns(
            this,
            AdbMdns.TLS_CONNECT,
            connectObserver,
            onMaxRefresh = {
                Log.w(tag, "搜索连接服务次数已达上限")
                onConnectServiceMaxRefresh()
            }
        ).apply { start() }
    }

    private fun onConnectServiceFound(port: Int) {
        retryHandler.post {
            Log.i(tag, "找到连接服务端口: $port")

            val preferences = StellarSettings.getPreferences()
            val tcpipPortEnabled = preferences.getBoolean(StellarSettings.TCPIP_PORT_ENABLED, true)
            val currentPort = preferences.getString(StellarSettings.TCPIP_PORT, "")

            if (tcpipPortEnabled && currentPort.isNullOrEmpty()) {
                preferences.edit {
                    putString(StellarSettings.TCPIP_PORT, port.toString())
                }
                Log.i(tag, "自动设置 TCP 端口: $port")
            }

            grantSecureSettingsPermission(port)
        }
    }

    @OptIn(DelicateCoroutinesApi::class)
    private fun grantSecureSettingsPermission(port: Int) {
        GlobalScope.launch(Dispatchers.IO) {
            try {
                val key = AdbKey(PreferenceAdbKeyStore(StellarSettings.getPreferences()), "stellar")

                val maxWait = 5000L
                val interval = 200L
                var elapsed = 0L
                while (elapsed < maxWait) {
                    try {
                        java.net.Socket("127.0.0.1", port).close()
                        break
                    } catch (_: Exception) {
                        kotlinx.coroutines.delay(interval)
                        elapsed += interval
                    }
                }

                AdbClient("127.0.0.1", port, key).use { client ->
                    client.connect()
                    val command = "pm grant $packageName android.permission.WRITE_SECURE_SETTINGS"
                    client.shellCommand(command) { output ->
                        Log.d(tag, "授权命令输出: ${String(output)}")
                    }
                }
                Log.i(tag, "WRITE_SECURE_SETTINGS 权限授权成功")
            } catch (e: Exception) {
                Log.e(tag, "自动授权 WRITE_SECURE_SETTINGS 失败", e)
            }

            retryHandler.post {
                navigateToStarter(port)
            }
        }
    }

    @OptIn(DelicateCoroutinesApi::class)
    private fun navigateToStarter(port: Int) {
        Log.i(tag, "配对完成，开始在端口 $port 启动内置服务")

        val startNotification = Notification.Builder(this, notificationChannel)
            .setSmallIcon(R.drawable.ic_stellar)
            .setContentTitle(getString(R.string.pairing_success))
            .setContentText(getString(R.string.searching_connect_service))
            .setOngoing(true)
            .build()
        try {
            if (atLeast34) {
                startForeground(notificationId, startNotification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(notificationId, startNotification)
            }
        } catch (_: Exception) {
        }

        // 内置模式：不再拉起 Stellar manager 的 ManagerActivity，
        // 直接通过 ADB 执行 starter 命令，等 Binder 就绪后广播结果。
        GlobalScope.launch(Dispatchers.IO) {
            val started = AdbStarter.startAdb("127.0.0.1", port)
            val ready = started && AdbStarter.waitForBinder()
            Log.i(tag, "内置服务启动结果: started=$started, ready=$ready")

            sendBroadcast(Intent(ACTION_PAIR_RESULT)
                .setPackage(packageName)
                .putExtra(EXTRA_PAIR_SUCCESS, ready))

            retryHandler.post {
                isRunning = false
                try {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } catch (_: Throwable) {
                }
                stopSelf()
            }
        }
    }

    private fun onConnectServiceMaxRefresh() {
        retryHandler.post {
            Log.w(tag, "连接服务搜索次数已达上限，尝试使用系统端口")

            val systemPort = roro.stellar.manager.util.EnvironmentUtils.getAdbTcpPort()
            if (systemPort in 1..65535) {
                grantSecureSettingsPermission(systemPort)
            } else {
                val notification = Notification.Builder(this, notificationChannel)
                    .setSmallIcon(R.drawable.ic_stellar)
                    .setContentTitle(getString(R.string.connect_service_not_found))
                    .setContentText(getString(R.string.please_open_app_manually))
                    .setAutoCancel(true)
                    .build()

                stopForeground(STOP_FOREGROUND_REMOVE)
                getSystemService(NotificationManager::class.java).notify(notificationId, notification)
                isRunning = false
                stopSelf()
            }
        }
    }

    private val stopNotificationAction by lazy {
        val pendingIntent = PendingIntent.getService(
            this,
            stopRequestId,
            stopIntent(this),
            if (atLeast31)
                PendingIntent.FLAG_IMMUTABLE
            else
                0
        )

        Notification.Action.Builder(
            null,
            getString(R.string.stop_search),
            pendingIntent
        )
            .build()
    }

    private val retryNotificationAction by lazy {
        val pendingIntent = PendingIntent.getService(
            this,
            retryRequestId,
            startIntent(this),
            if (atLeast31)
                PendingIntent.FLAG_IMMUTABLE
            else
                0
        )

        Notification.Action.Builder(
            null,
            getString(R.string.retry),
            pendingIntent
        )
            .build()
    }

    private val stopAndRetryNotificationAction by lazy {
        val pendingIntent = PendingIntent.getService(
            this,
            stopAndRetryRequestId,
            stopAndRetryIntent(this),
            if (atLeast31)
                PendingIntent.FLAG_IMMUTABLE
            else
                0
        )

        Notification.Action.Builder(
            null,
            getString(R.string.cannot_find_pairing),
            pendingIntent
        )
            .build()
    }

    /** 每次按端口新建动作：避免复用旧 PendingIntent 导致端口没传进去。 */
    private fun buildReplyAction(port: Int): Notification.Action {
        val remoteInput = RemoteInput.Builder(remoteInputResultKey).run {
            setLabel(getString(R.string.pairing_code))
            build()
        }

        val pendingIntent = PendingIntent.getForegroundService(
            this,
            replyRequestId,
            replyIntent(this, port),
            if (atLeast31)
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            else
                PendingIntent.FLAG_UPDATE_CURRENT
        )

        return Notification.Action.Builder(
            null,
            getString(R.string.enter_pairing_code_action),
            pendingIntent
        )
            .addRemoteInput(remoteInput)
            .build()
    }

    private val searchingNotification by lazy {
        Notification.Builder(this, notificationChannel)
            .setSmallIcon(R.drawable.ic_stellar)
            .setContentTitle(getString(R.string.searching_pairing_service))
            .addAction(stopNotificationAction)
            .addAction(stopAndRetryNotificationAction)
            .build()
    }

    private fun createInputNotification(port: Int): Notification =
        Notification.Builder(this, notificationChannel)
            .setContentTitle(getString(R.string.pairing_service_found))
            .setSmallIcon(R.drawable.ic_stellar)
            .addAction(buildReplyAction(port))
            .build()

    private fun createMaxRefreshNotification(): Notification =
        Notification.Builder(this, notificationChannel)
            .setSmallIcon(R.drawable.ic_stellar)
            .setContentTitle(getString(R.string.pairing_service_not_found))
            .setContentText(getString(R.string.ensure_wireless_debugging_open))
            .addAction(retryNotificationAction)
            .build()

    private val workingNotification by lazy {
        Notification.Builder(this, notificationChannel)
            .setContentTitle(getString(R.string.pairing_in_progress))
            .setSmallIcon(R.drawable.ic_stellar)
            .build()
    }

    private fun createManualInputNotification(port: Int): Notification =
        Notification.Builder(this, notificationChannel)
            .setSmallIcon(R.drawable.ic_stellar)
            .setContentTitle(getString(R.string.search_stopped))
            .setContentText(if (port > 0) getString(R.string.enter_pairing_code) else getString(R.string.pairing_service_not_found_retry))
            .addAction(if (port > 0) buildReplyAction(port) else retryNotificationAction)
            .build()

    override fun onBind(intent: Intent?): IBinder? = null
}


