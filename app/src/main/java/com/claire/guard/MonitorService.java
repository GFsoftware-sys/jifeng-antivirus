package com.claire.guard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class MonitorService extends Service {

    private static final String CHANNEL_ID = "monitor_channel";
    private static final int NOTIFICATION_ID = 1001;
    /** 亮屏扫描间隔（活跃防护）。全量 getInstalledPackages 是 PM 最贵的调用，
     *  10s 太密：锁机场景处置延迟 <1s（OCR/装包即检路径）本来就与轮询无关，
     *  轮询只承担"装包漏检/复活兜底"职责，30s 完全够用且常亮屏 CPU 占用大幅下降。 */
    private static final long INTERVAL_ACTIVE_MS = 30000L;
    /** 熄屏扫描间隔（无可见攻击面，降频省电；占用对正常运行零感知）。 */
    private static final long INTERVAL_IDLE_MS = 120000L;
    /** 连续无变化的扫描轮数阈值：达到后进入深度静默（仅事件驱动，不轮询）。
     *  装包/复活/锁机话术全部走事件回调，与轮询无关，静默不损失防护。 */
    private static final int QUIET_AFTER_STABLE_ROUNDS = 3;
    public static final String ACTION_STOP = "com.claire.guard.STOP_MONITOR";

    private final Handler handler = new Handler();
    /** 扫描进行中守卫：处置流水线含"复活探测"等待（每应用约 0.6~1.2s），放工作线程避免 ANR。 */
    private volatile boolean scanning = false;
    private final Set<String> handled = new HashSet<>();
    /** 默认桌面硬保护已提示过的应用（避免每轮重复记日志）。 */
    private final Set<String> homeGuarded = new HashSet<>();
    /** 深度静默状态：连续 N 轮无新威胁后不再轮询（事件驱动全保留），装包/唤醒时解除。 */
    private volatile boolean quietMode = false;
    /** 连续"无新处置、无新风险应用"的轮数。 */
    private int stableRounds = 0;
    private Runnable loop;

    /** 壁纸变化事件接收器：系统受保护广播，应用无法伪造，只能接收。 */
    private final android.content.BroadcastReceiver wallpaperReceiver =
            new android.content.BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    handler.post(new Runnable() {
                        @Override
                        public void run() {
                            WallpaperGuard.tick(MonitorService.this);
                        }
                    });
                }
            };
    /** 事件漏发时的兜底时间戳（10 分钟一次，而不是每轮扫描都读壁纸）。 */
    private long lastWallpaperTickAt = 0;

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel();
        // 壁纸防护改为事件驱动：系统改壁纸时立刻核对，不再每轮扫描都读一次
        try {
            android.content.IntentFilter filter =
                    new android.content.IntentFilter(Intent.ACTION_WALLPAPER_CHANGED);
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(wallpaperReceiver, filter, RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(wallpaperReceiver, filter);
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            userStop = true; // 用户主动停止，onDestroy 不再自拉起
            // 通知栏停止 = 关闭实时防护：同步关闭总开关并让插件立即停用
            Prefs.setAllProtection(this, false);
            AxeronBridge.syncPluginConfig(this);
            stopSelf();
            return START_NOT_STICKY;
        }
        userStop = false;
        startForeground("权限监控运行中…");
        startLoop();
        // 音频骚扰锁机监测（O泡果奶 家族运行时兜底）：随行为监控开关联动
        AudioHarassWatcher.start(this);
        maybeRequestShieldAdmin();
        // 检测进程（Shizuku shell 观测，溯源数据源）+ 应用内看门狗 + shell 侧看门狗
        DetectionProcess.start(this);
        DetectionWatchdog.start(this);
        // 无障碍防护：病毒用 shell 批量 pm disable 其它无障碍服务时逐轮恢复
        AccessibilityShield.start(this);
        final Context ctx = getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                // 能力通道自检：旧版本误处置可能把 Dhizuku/Shizuku 冻结，这里尝试恢复
                ShizukuShell.healProviders(ctx);
                ShizukuShell.watchdog(ctx, true);
                // 重启/开机后自动拉起无障碍：快路径直写 + Shizuku 组件级兜底
                AccessibilityShield.ensureSelfNow(ctx);
                // 防卸载自保护：只走内置设备管理员（管理员已激活时补设卸载封锁）
                DhizukuGuard.ensureIfNeeded(ctx);
            }
        }, "guard-shell-watchdog-svc").start();
        return START_STICKY;
    }

    /** 用户主动停止标志：区分"用户关防护"与"病毒杀进程"，仅后者自拉起。 */
    private static volatile boolean userStop = false;

    /**
     * 护盾自保护引导（一次性）：防护开启且设备管理员未激活时弹系统激活
     * 对话框，用户手动点「激活」后由 ShieldAdminReceiver.onEnabled 立即调用
     * setUninstallBlocked 封锁卸载。不再走 Dhizuku 设备主人链路。
     */
    private void maybeRequestShieldAdmin() {
        if (!Prefs.isProtect(this)) return;
        if (ShieldAdminReceiver.isActive(this)) return;
        if (Prefs.isAdminPrompted(this)) return;
        Prefs.markAdminPrompted(this);
        Prefs.addLog(this, "护盾自保护：建议手动激活设备管理员——激活后病毒将无法强行停止或卸载疾风");
        ShieldAdminReceiver.requestActivate(this);
    }

    private void startLoop() {
        handler.removeCallbacksAndMessages(null);
        loop = new Runnable() {
            @Override
            public void run() {
                // 处置流水线（结束进程→冻结→复活探测→吊销）含等待，须在工作线程执行；
                // scanning 守卫保证上一轮没跑完时不重入，避免两次扫描交叉处置同一应用。
                if (!scanning) {
                    scanning = true;
                    new Thread(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                scanOnce();
                            } finally {
                                scanning = false;
                            }
                        }
                    }).start();
                }
                // 自适应频率：亮屏 30s 活跃防护；熄屏无可见攻击面，120s 降频省电。
                // 深度静默：连续 3 轮无任何新威胁后停轮询（装包/复活/锁机话术
                // 全部走事件回调，不依赖轮询），亮屏或装包事件到来时自动解除。
                android.os.PowerManager pm =
                        (android.os.PowerManager) getSystemService(Context.POWER_SERVICE);
                boolean interactive = pm != null && pm.isInteractive();
                if (interactive && quietMode) {
                    quietMode = false;
                    stableRounds = 0;
                    Prefs.addLog(MonitorService.this, "屏幕已点亮，恢复轮询扫描");
                }
                if (quietMode) {
                    // 静默期仍保留一条极低频心跳（熄屏 5 分钟一次），
                    // 兼顾"零感知占用"与"事件回调失效时的兜底"。
                    handler.postDelayed(this, INTERVAL_IDLE_MS * 5);
                } else {
                    handler.postDelayed(this, interactive ? INTERVAL_ACTIVE_MS : INTERVAL_IDLE_MS);
                }
            }
        };
        // 立即先扫一轮（装载了锁机病毒时不必等 30 秒），后续由 loop 自调度
        handler.post(loop);
    }

    /** 供 InstallWatchReceiver 调用：有新包装机时立即解除深度静默并排一次扫描。 */
    public static void wakeForInstall(Context c) {
        // MonitorService 非常驻单例，这里经一次 startService 触发 onStartCommand 重启轮询
        try {
            c.startService(new Intent(c, MonitorService.class));
        } catch (Exception ignored) {
        }
    }

    private void scanOnce() {
        checkSelfProtection();
        List<MonitorEngine.AppRisk> apps = MonitorEngine.scan(this);

        // 壁纸防护看门狗：在后台扫描里顺路核对壁纸指纹，拦截灰名单/确诊/黑名单
        // 应用把壁纸改成恐吓图片（已回滚 + 冻结，见 WallpaperGuard）。
        // 壁纸防护：正常由 ACTION_WALLPAPER_CHANGED 事件触发，这里只做 10 分钟兜底，
        // 避免个别 ROM 不发广播时失守，同时把每轮的壁纸读取降为零
        long nowWallpaper = System.currentTimeMillis();
        if (nowWallpaper - lastWallpaperTickAt >= 10 * 60_000L) {
            lastWallpaperTickAt = nowWallpaper;
            WallpaperGuard.tick(this);
        }

        // 多步主防：对评分>0 的可疑应用顺路核实悬浮窗"实际授予"状态（AppOps，
        // 非仅 Manifest 声明）并入链——锁机链的前置信号。仅对 scan 返回的少数
        // 可疑应用做 AppOps 查询（通常 <10 次/轮），不新增任何遍历。
        if (Prefs.isProtect(this) && Prefs.isMonitor(this) && !apps.isEmpty()) {
            android.app.AppOpsManager appOps =
                    (android.app.AppOpsManager) getSystemService(Context.APP_OPS_SERVICE);
            if (appOps != null) {
                for (MonitorEngine.AppRisk app : apps) {
                    try {
                        android.content.pm.ApplicationInfo ai =
                                getPackageManager().getApplicationInfo(app.pkg, 0);
                        if (appOps.checkOpNoThrow(android.app.AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW,
                                ai.uid, app.pkg) == android.app.AppOpsManager.MODE_ALLOWED) {
                            BehaviorChain.record(this, app.pkg, BehaviorChain.EVT_OVERLAY_ON);
                        }
                    } catch (Exception ignored) {
                    }
                }
            }
        }

        int cut = 0;

        // 新应用第一次运行先检测：首次进入前台时立即完整评估一次，不等轮询
        if (Prefs.isFirstRunCheck(this) && Prefs.isProtect(this)) {
            String fg = AutoGrantService.currentFgPkg();
            if (!fg.isEmpty() && !fg.equals(getPackageName()) && !handled.contains(fg)
                    && !Prefs.getFirstRunChecked(this).contains(fg)) {
                Prefs.addFirstRunChecked(this, fg);
                MonitorEngine.AppRisk risk = MonitorEngine.assess(this, fg);
                if (risk != null && risk.risk) {
                    handled.add(fg);
                    if (ThreatResponse.intercept(this, risk)) {
                        cut++;
                    } else {
                        MonitorEngine.cut(this, risk);
                        cut++;
                        Prefs.addLog(this, "【首次运行检测】" + risk.label + "：" + risk.reasons);
                    }
                }
            }
        }

        // 批量预强杀：本轮所有待处置应用先一次性打停，再逐个走完整处置流水线。
        // 串行 cut 每个含复活探测与冻结等待，10 个目标可能拖到分钟级；
        // 先把进程全部停掉，病毒就没机会在排队期间继续作恶（处置力度不变）。
        if (!Prefs.THREAT_PROMPT.equals(Prefs.getThreatAction(this))) {
            for (MonitorEngine.AppRisk app : apps) {
                if (!app.risk || app.homeDefault) continue;
                if (handled.contains(app.pkg)) continue;
                try {
                    // 轻量止损：只强停进程，完整的断权/冻结/复活复核由后面的 cut() 执行，
                    // 避免重复跑一遍完整 hardKill（那会让每个目标的特权调用翻倍）
                    ShizukuShell.exec(this, "am force-stop " + app.pkg);
                } catch (Throwable ignored) {
                }
            }
        }

        for (MonitorEngine.AppRisk app : apps) {
            if (!app.risk) continue;

            // 默认桌面硬保护：强杀当前默认桌面会导致系统无桌面可用（无法操作手机），
            // 影响极其恶劣。任何模式下都不自动处置，只记录并提示用户人工核实；
            // 用户换用其他桌面后本保护自动失效，该应用重新纳入处置范围。
            if (app.homeDefault) {
                if (homeGuarded.add(app.pkg)) {
                    Prefs.addLog(this, "「" + app.label + "」为当前默认桌面（评分 " + app.score
                            + "：" + app.reasons + "），已跳过自动处置——强杀默认桌面会导致系统无桌面可用，请人工核实");
                }
                continue;
            }

            // 处置动作与严格模式完全一致（吊销 + 摘管理员 + 冻结 + 断进程 + 防御介入），
            // 两个模式的唯一差别是判定阈值（日常 7 / 严格 4）——越过阈值即按用户选择的
            // 处置方式执行，不再区分"有图标先只记录"。
            if (handled.contains(app.pkg)) continue;
            handled.add(app.pkg);

            // 单个应用处置异常不得中断整轮：一个包失败也要继续处置后面的包
            try {
                // 威胁响应：用户选择「悬浮窗提示」时不自动处置，弹独立窗口由用户决定
                if (ThreatResponse.intercept(this, app)) {
                    cut++;
                    continue;
                }

                int count = MonitorEngine.cut(this, app);
                cut++;
                String evidence = app.signature != null
                        ? app.signature
                        : (app.blacklisted ? "用户黑名单：" + app.reasons
                        : (app.confirmed ? "确诊组合：" + app.reasons : "评分过线：" + app.reasons));
                String resultText;
                if (count > 0) {
                    resultText = "，已吊销 " + count + " 项运行时权限";
                } else if (count == 0) {
                    resultText = "，未取得权限处置结果（通道受限，请手动核实）";
                } else {
                    resultText = "，仅清理后台进程，未冻结/未断权（需 Shizuku 或 Dhizuku）";
                }
                Prefs.addLog(this, "【" + (app.confirmed ? "确诊" : "查杀") + "】" + app.label + "：" + evidence
                        + resultText);
                AlertHelper.show(this,
                        app.confirmed ? "疾风反病毒 · 确诊木马" : "疾风反病毒 · 已查杀高风险应用",
                        "检测到" + (app.confirmed ? "确诊木马" : "高风险应用") + "「" + app.label + "」\n" + evidence
                                + "\n\n已按可用通道尽力处置（断权 / 冻结 / 强停），具体结果见防护日志"
                                + "。误判可回主界面一键解冻；确认是病毒请立即卸载。",
                        app.pkg);
                LockwareResponder.intervene(this, app.pkg, app.label, evidence);
            } catch (Throwable e) {
                Prefs.addLog(this, "处置「" + app.label + "」（" + app.pkg + "）异常，已跳过："
                        + e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage()));
            }
        }

        String time = new SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(new Date());
        // 深度静默计数：本轮有处置、或有新的风险应用出现 → 重置；
        // 连续 3 轮无变化 → 进入静默（事件驱动全保留，不损失防护）。
        boolean anyNewRisk = false;
        for (MonitorEngine.AppRisk app : apps) {
            if (app.risk && !handled.contains(app.pkg)) { anyNewRisk = true; break; }
        }
        if (cut > 0 || anyNewRisk) {
            stableRounds = 0;
            quietMode = false;
        } else if (++stableRounds >= QUIET_AFTER_STABLE_ROUNDS) {
            quietMode = true;
        }
        updateNotification("上次扫描 " + time + " · " + modeText() + " · 检查 " + apps.size() + " 个应用"
                + (cut > 0 ? " · 本次处置 " + cut + " 个" : "")
                + (quietMode ? " · 深度静默（事件驱动）" : "")
                + degradeSuffix()
                + (ShizukuShell.ready() ? "" : " · Shizuku 通道未就绪"));
    }

    // ---------- 权限自保监控（对标游龙 monitorPermissionDegrade）： ----------
    // 防护自身依赖的权限被用户或恶意应用关闭时，立刻写日志并在常驻通知上亮出降级状态，
    // 避免"以为开着防护实际已失明"的静默失效。

    private Boolean lastA11yOk;
    private Boolean lastOverlayOk;
    private Boolean lastAdminOk;

    private void checkSelfProtection() {
        String enabled = android.provider.Settings.Secure.getString(
                getContentResolver(), android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        boolean a11yMaster = android.provider.Settings.Secure.getInt(
                getContentResolver(),
                android.provider.Settings.Secure.ACCESSIBILITY_ENABLED, 0) == 1;
        boolean a11yOk = a11yMaster && enabled != null && enabled.contains(
                new android.content.ComponentName(this, AutoGrantService.class).flattenToString());
        boolean overlayOk = android.provider.Settings.canDrawOverlays(this);
        // 护盾自保护状态：激活后被解除（需用户进系统设置操作）立即告警——
        // 解除后护盾重新暴露给"强行停止/卸载"攻击面。
        boolean adminOk = ShieldAdminReceiver.isActive(this);

        if (lastA11yOk != null && lastA11yOk != a11yOk) {
            Prefs.addLog(this, a11yOk
                    ? "防护能力恢复：无障碍已重新开启，锁机检测与自动授权恢复工作"
                    : "防护能力降级：无障碍已关闭，锁机检测与自动授权失效，请在系统设置重新开启");
        }
        if (lastOverlayOk != null && lastOverlayOk != overlayOk) {
            Prefs.addLog(this, overlayOk
                    ? "防护能力恢复：悬浮窗已重新开启，告警弹窗可正常显示"
                    : "防护能力降级：悬浮窗已关闭，告警弹窗无法显示");
        }
        if (lastAdminOk != null && lastAdminOk != adminOk) {
            Prefs.addLog(this, adminOk
                    ? "护盾自保护已生效：设备管理员激活，病毒无法强行停止/卸载疾风"
                    : "防护能力降级：设备管理员被解除，护盾可被强行停止或卸载，建议重新激活");
        }
        // 管理员在位但卸载封锁未生效（或被解除）时补设；管理员未激活不反复弹窗
        if (adminOk && Prefs.isProtect(this)) {
            DhizukuGuard.ensureIfNeeded(this);
        }
        // 无障碍保活（直跑通道）：被病毒摘除/禁用时用 shell 立即补回
        if (!a11yOk) {
            ShizukuShell.keepSelfAccessibility(this, enabled);
        }
        lastA11yOk = a11yOk;
        lastOverlayOk = overlayOk;
        lastAdminOk = adminOk;
    }

    private String degradeSuffix() {
        if (Boolean.FALSE.equals(lastA11yOk)) return " · 无障碍已丢失";
        if (Boolean.FALSE.equals(lastOverlayOk)) return " · 悬浮窗已丢失";
        if (Boolean.FALSE.equals(lastAdminOk)) return " · 自保护未激活";
        return "";
    }

    private String modeText() {
        return Prefs.isStrict(this) ? "严格模式" : "日常模式";
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                    "权限监控", NotificationManager.IMPORTANCE_LOW);
            getSystemService(NotificationManager.class).createNotificationChannel(channel);
        }
    }

    private void startForeground(String text) {
        Notification notification = buildNotification(text);
        if (Build.VERSION.SDK_INT >= 34) {
            // Android 14+：specialUse 不受 Android 15 的 dataSync 6 小时/天限制
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void updateNotification(String text) {
        getSystemService(NotificationManager.class).notify(NOTIFICATION_ID, buildNotification(text));
    }

    private Notification buildNotification(String text) {
        Intent stop = new Intent(this, MonitorService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 0, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        return builder
                .setContentTitle("疾风反病毒 · 权限监控")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(null, "停止监控", stopPi).build())
                .build();
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        try {
            unregisterReceiver(wallpaperReceiver);
        } catch (Throwable ignored) {
        }
        AudioHarassWatcher.stop();
        handler.removeCallbacksAndMessages(null);
        if (userStop || !Prefs.isProtect(this)) {
            // 用户主动关闭防护：检测进程与看门狗一并停止（避免关防护后仍在后台观测）
            DetectionProcess.stop();
            DetectionWatchdog.stop();
            AccessibilityShield.stop();
            final Context ctx = getApplicationContext();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    ShizukuShell.watchdog(ctx, false);
                }
            }, "guard-shell-watchdog-stop").start();
        }
        // 防病毒杀进程：非用户主动停止（病毒 am kill / 系统回收）时 2 秒后
        // 自拉起防护服务。DeviceAdmin 生效时病毒连"强行停止"入口都没有，
        // 此处兜底的是普通 kill 路径（onDestroy 正常回调的场景）。
        if (!userStop && Prefs.isProtect(this)) {
            try {
                Intent i = new Intent(this, MonitorService.class);
                android.app.PendingIntent pi = android.app.PendingIntent.getForegroundService(
                        this, 0, i, android.app.PendingIntent.FLAG_IMMUTABLE);
                android.app.AlarmManager am = (android.app.AlarmManager)
                        getSystemService(Context.ALARM_SERVICE);
                if (am != null) {
                    am.set(android.app.AlarmManager.RTC,
                            System.currentTimeMillis() + 2000, pi);
                    Prefs.addLog(this, "检测到防护服务被异常终止，已自动重启（护盾自保护）");
                }
            } catch (Exception ignored) {
            }
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
