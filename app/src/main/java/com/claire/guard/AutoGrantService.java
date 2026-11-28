package com.claire.guard;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.View;
import android.view.WindowManager;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class AutoGrantService extends AccessibilityService {

    private static final List<String> WATCHED = Arrays.asList(
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.google.android.permissioncontroller",
            "com.android.permissioncontroller",
            "com.miui.packageinstaller",
            "com.samsung.android.packageinstaller",
            "com.rosan.dhizuku"
    );

    private static final String[] CONFIRM_TEXTS = {
            "继续安装", "安装", "始终允许", "允许", "授权", "同意",
            "继续", "下一步", "完成", "确定"
    };

    /** 锁机病毒防护：同包命中去抖间隔。 */
    private static final long HIT_DEBOUNCE_MS = 60_000;
    private static final Map<String, Long> LAST_HIT = new HashMap<>();
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();

    private static volatile AutoGrantService instance;

    @Override
    protected void onServiceConnected() {
        instance = this;
        // 无障碍（重）连上后立即重建可疑名单，避免启动初期灰名单为空漏检
        invalidateGrayCache();
        // 防护开启时挂起常态 1 像素悬浮窗（被覆盖即重新拉取并追溯覆盖者）
        if (Prefs.isProtect(this)) startDot();
        // 重连恢复：病毒可能把疾风的无障碍一起摘掉，服务重连后要把未关闭的
        // 防御介入覆盖层重新压回最顶层，否则拦截界面会随服务断开一起消失。
        if (pendingCoverTitle != null) {
            coverTitle = pendingCoverTitle;
            coverMessage = pendingCoverMessage == null ? "" : pendingCoverMessage;
            attachCover();
            coverHandler.removeCallbacks(coverWatchdog);
            coverHandler.postDelayed(coverWatchdog, 800);
            Prefs.addLog(this, "防御介入：无障碍服务已重连，覆盖层已恢复显示");
        }
        // 开启全局按键过滤：1.2 秒内按下触发键位序列（默认 加→减→加，可在设置修改）唤出紧急介入面板。
        // onKeyEvent 必须始终快速返回 false 放行，否则会吃掉系统音量调节。
        AccessibilityServiceInfo info = getServiceInfo();
        if (info != null) {
            info.flags |= AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS;
            setServiceInfo(info);
        }
    }

    // ---------- 紧急介入触发键位序列 → 紧急介入（对标游龙音量键救援触发） ----------

    /** 连按判定窗口 1.2 秒（原 2 秒收紧）：扫描轮询间隔拉长到 30/120s 后，
     *  紧急介入是检测空档里唯一的即时手动通道，判定更灵敏才能"按完立刻出"。 */
    private static final long VOLUME_TRIGGER_WINDOW_MS = 1200;
    /** 已匹配的序列进度。序列取自 Prefs（U=音量加 D=音量减，默认 加→减→加）。 */
    private static int volumeProgress = 0;
    private static long volumeFirstPressAt = 0;

    @Override
    protected boolean onKeyEvent(KeyEvent event) {
        if (event.getAction() == KeyEvent.ACTION_DOWN
                && (event.getKeyCode() == KeyEvent.KEYCODE_VOLUME_DOWN
                    || event.getKeyCode() == KeyEvent.KEYCODE_VOLUME_UP)) {
            char key = event.getKeyCode() == KeyEvent.KEYCODE_VOLUME_UP ? 'U' : 'D';
            String seq = Prefs.getVolumeTrigger(this);
            long now = SystemClock.elapsedRealtime();
            if (now - volumeFirstPressAt > VOLUME_TRIGGER_WINDOW_MS) {
                volumeProgress = 0;
                volumeFirstPressAt = now;
            }
            if (key == seq.charAt(volumeProgress)) {
                volumeProgress++; // 匹配序列下一键，前进
            } else if (key == seq.charAt(0)) {
                // 按错但等于首键（如 UDU 按成 U U）：从 1 重新累计并重开计时窗
                volumeProgress = 1;
                volumeFirstPressAt = now;
            } else {
                // 完全按错：进度清零，窗口重开
                volumeProgress = 0;
                volumeFirstPressAt = now;
            }
            if (volumeProgress >= seq.length()) {
                volumeProgress = 0;
                launchEmergencyPanel();
            }
        }
        return false; // 一律放行，音量照常调节（按下时的音量变化本身就是触发反馈）
    }

    private void launchEmergencyPanel() {
        // 无障碍覆盖层可用时：与自动拦截一样用 TYPE_ACCESSIBILITY_OVERLAY 显示，
        // 病毒的无障碍锁机页无法覆盖；未开启无障碍才退回普通 Activity。
        if (instance != null) {
            instance.showEmergencyCover("");
            return;
        }
        Intent i = new Intent(this, EmergencyActivity.class);
        if (!EmergencyActivity.launch(this, i, true)) {
            Prefs.addLog(this, "紧急介入：音量键触发成功，但打开面板失败");
        }
    }

    /** 音量键触发的紧急介入覆盖层（与自动触发同一窗口层级）。 */
    private void showEmergencyCover(String note) {
        String fg = currentFgPkg();
        String fgLabel = fg.isEmpty() ? "未知（需开启无障碍）" : labelOf(fg);
        boolean firstOpen = !emergencyMode;
        StringBuilder msg = new StringBuilder()
                .append("当前前台：").append(fgLabel).append('\n')
                .append("2 秒后自动处置白名单外、带悬浮窗/无障碍/设备管理器的第三方应用。");
        if (!note.isEmpty()) {
            msg.append("\n\n").append(note);
        }
        emergencyMode = true;
        coverTitle = "音量键已触发紧急介入";
        coverMessage = msg.toString();
        pendingCoverTitle = coverTitle;
        pendingCoverMessage = coverMessage;
        attachCover();
        coverHandler.removeCallbacks(coverWatchdog);
        coverHandler.postDelayed(coverWatchdog, 1500);
        // 首次弹出：等待 2 秒后自动清场（给用户一个取消/看清局面的窗口）
        if (firstOpen) {
            coverHandler.removeCallbacks(emergencySweep);
            coverHandler.postDelayed(emergencySweep, 2000);
        }
        // 触发即静音：掐断锁机/勒索病毒的大音量施压
        try {
            VolumeCap.capAsync(this);
        } catch (Throwable ignored) {
        }
        Prefs.addLog(this, "紧急介入：音量键触发，已通过无障碍覆盖层显示");
    }

    /** 紧急介入 2 秒后的自动清场任务。 */
    private final Runnable emergencySweep = new Runnable() {
        @Override
        public void run() {
            sweepPrivilegedThirdParty();
        }
    };

    /**
     * 手动紧急介入自动处置：扫描白名单外的第三方应用，
     * 对「有悬浮窗 / 已启用无障碍 / 激活了设备管理器」的全部强杀并冻结。
     */
    private void sweepPrivilegedThirdParty() {
        final Context app = getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                String tmp;
                try {
                    tmp = doSweep(app);
                } catch (Throwable e) {
                    tmp = "自动处置失败：" + e.getMessage();
                }
                final String note = tmp;
                coverHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        coverMessage = note;
                        pendingCoverMessage = note;
                        attachCover();
                    }
                });
            }
        }, "emergency-sweep").start();
    }

    private String doSweep(Context app) {
        java.util.List<String> targets = new java.util.ArrayList<>();
        java.util.Set<String> whitelist = Prefs.getWhitelist(app);
        java.util.Set<String> accPkgs = new java.util.HashSet<>();
        try {
            android.view.accessibility.AccessibilityManager am =
                    (android.view.accessibility.AccessibilityManager)
                            app.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (am != null) {
                for (android.accessibilityservice.AccessibilityServiceInfo info
                        : am.getEnabledAccessibilityServiceList(
                                android.accessibilityservice.AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
                    if (info.getResolveInfo() != null && info.getResolveInfo().serviceInfo != null) {
                        accPkgs.add(info.getResolveInfo().serviceInfo.packageName);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        java.util.Set<String> adminPkgs = new java.util.HashSet<>();
        try {
            android.app.admin.DevicePolicyManager dpm =
                    (android.app.admin.DevicePolicyManager)
                            app.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm != null) {
                java.util.List<android.content.ComponentName> admins = dpm.getActiveAdmins();
                if (admins != null) {
                    for (android.content.ComponentName cn : admins) {
                        adminPkgs.add(cn.getPackageName());
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        android.app.AppOpsManager ops = (android.app.AppOpsManager)
                app.getSystemService(Context.APP_OPS_SERVICE);
        java.util.List<android.content.pm.ApplicationInfo> apps =
                app.getPackageManager().getInstalledApplications(0);
        for (android.content.pm.ApplicationInfo ai : apps) {
            String pkg = ai.packageName;
            if (pkg == null || pkg.equals(app.getPackageName()) || "android".equals(pkg)) continue;
            if ((ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            if (whitelist.contains(pkg) || SystemAppGuard.isProtected(pkg)) continue;
            boolean overlay = false;
            try {
                if (ops != null) {
                    overlay = ops.unsafeCheckOpNoThrow(
                            android.app.AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW,
                            ai.uid, pkg) == android.app.AppOpsManager.MODE_ALLOWED;
                }
            } catch (Throwable ignored) {
            }
            if (overlay || accPkgs.contains(pkg) || adminPkgs.contains(pkg)) {
                targets.add(pkg);
            }
        }
        if (targets.isEmpty()) {
            return "自动处置完成：未发现白名单外带悬浮窗/无障碍/设备管理器的第三方应用。";
        }
        StringBuilder sb = new StringBuilder("已自动处置 ").append(targets.size())
                .append(" 个应用：\n");
        for (String p : targets) {
            sb.append("· ").append(labelOf(p)).append('\n');
            try {
                ShizukuShell.hardKill(app, p);
            } catch (Throwable ignored) {
            }
        }
        try {
            DhizukuGuard.freezeSync(app, targets);
        } catch (Throwable ignored) {
        }
        Prefs.addLog(app, "手动紧急介入：自动处置 " + targets.size()
                + " 个白名单外带悬浮窗/无障碍/设备管理器的第三方应用");
        return sb.toString();
    }

    /** 从覆盖层直接切断当前前台应用（走与正常处置相同的流水线）。 */
    private void cutForegroundFromCover() {
        final String fg = currentFgPkg();
        if (fg.isEmpty() || fg.equals(getPackageName())) {
            showEmergencyCover("未识别到可处置的前台应用");
            return;
        }
        final Context app = getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                String note;
                try {
                    MonitorEngine.AppRisk risk = MonitorEngine.assess(app, fg);
                    int count = MonitorEngine.cut(app, risk);
                    note = "已切断「" + labelOf(fg) + "」：" + count + " 项处置完成";
                } catch (Throwable e) {
                    note = "切断「" + labelOf(fg) + "」失败：" + e.getMessage();
                }
                final String result = note;
                coverHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        showEmergencyCover(result);
                    }
                });
            }
        }, "emergency-cut").start();
    }

    private String labelOf(String pkg) {
        try {
            android.content.pm.ApplicationInfo ai =
                    getPackageManager().getApplicationInfo(pkg, 0);
            return getPackageManager().getApplicationLabel(ai).toString();
        } catch (Throwable e) {
            return pkg;
        }
    }

    // ---------- 防御介入覆盖层：无障碍覆盖层通道（对抗「终末神明」类窗口层级） ----------
    // 「终末神明Plus」用 TYPE_ACCESSIBILITY_OVERLAY(2032) 全屏锁机，层级压在普通悬浮窗层
    // TYPE_APPLICATION_OVERLAY(2038) 之上——原防御介入覆盖层盖不住它的根因。疾风自身的
    // 无障碍服务可添加同通道覆盖层：同层窗口后加者居上，看门狗每 1.5 秒检查一次，
    // 发现被其它无障碍覆盖层盖住（病毒重拉）立即重新添加抢回顶层。

    private View coverView;
    private String coverTitle = "";
    private String coverMessage = "";
    private boolean emergencyMode;
    private long coverAttachAt = 0;
    private long lastCoverLogAt = 0;
    /** 待恢复的覆盖层内容：病毒可能把疾风的无障碍服务一起摘掉，重连后要自动重新压回去。 */
    private static volatile String pendingCoverTitle;
    private static volatile String pendingCoverMessage;
    private final Handler coverHandler = new Handler(Looper.getMainLooper());

    /** 无障碍服务已连接（覆盖层通道可用的前提）。 */
    public static boolean isRunning() {
        return instance != null;
    }

    /** 显示防御介入覆盖层（无障碍覆盖层，可压住病毒的同层覆盖层）。 */
    public static void showDefenseCover(final String title, final String message) {
        final AutoGrantService s = instance;
        if (s == null) return;
        s.coverHandler.post(new Runnable() {
            @Override
            public void run() {
                s.coverTitle = title == null ? "" : title;
                s.coverMessage = message == null ? "" : message;
                s.emergencyMode = false;
                s.coverHandler.removeCallbacks(s.emergencySweep);
                pendingCoverTitle = s.coverTitle;
                pendingCoverMessage = s.coverMessage;
                s.attachCover();
                s.coverHandler.removeCallbacks(s.coverWatchdog);
                s.coverHandler.postDelayed(s.coverWatchdog, 1500);
            }
        });
    }

    /** 关闭防御介入覆盖层。 */
    public static void hideDefenseCover() {
        final AutoGrantService s = instance;
        if (s == null) return;
        s.coverHandler.post(new Runnable() {
            @Override
            public void run() {
                s.coverHandler.removeCallbacks(s.coverWatchdog);
                pendingCoverTitle = null;
                pendingCoverMessage = null;
                s.detachCover();
            }
        });
    }

    private void attachCover() {
        try {
            WindowManager wm = (WindowManager) getSystemService(Context.WINDOW_SERVICE);
            if (wm == null) return;
            if (coverView != null) {
                try {
                    wm.removeView(coverView);
                } catch (Exception ignored) {
                }
                coverView = null;
            }
            // buildCover 只构建视图，不再自行 addView（旧实现会在内部先加一次，
            // 这里再按无障碍层加第二次直接抛异常，留下一个无人跟踪的覆盖层 →
            // 用户点"关闭覆盖层"只移除普通悬浮窗，无障碍层那层关不掉）。
            if (emergencyMode) {
                coverView = DefenseCoverOverlay.buildEmergencyCover(
                        getApplicationContext(), coverTitle, coverMessage,
                        new Runnable() {
                            @Override
                            public void run() {
                                cutForegroundFromCover();
                            }
                        });
            } else {
                coverView = DefenseCoverOverlay.buildCover(
                        getApplicationContext(), coverTitle, coverMessage);
            }
            WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                    WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                            | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    android.graphics.PixelFormat.TRANSLUCENT);
            wm.addView(coverView, lp);
            coverAttachAt = SystemClock.elapsedRealtime();
        } catch (Exception e) {
            // 个别 ROM 拒绝无障碍覆盖层：降级普通悬浮窗层，不能什么都不显示
            coverView = null;
            DefenseCoverOverlay.showAppOverlay(getApplicationContext(), coverTitle, coverMessage);
        }
    }

    private void detachCover() {
        if (coverView != null) {
            try {
                WindowManager wm = (WindowManager) getSystemService(Context.WINDOW_SERVICE);
                if (wm != null) wm.removeView(coverView);
            } catch (Exception ignored) {
            }
            coverView = null;
        }
    }

    /** 看门狗间隔：被覆盖后要尽快抢回顶层，1.5 秒太慢（病毒可高频重加窗口）。 */
    private static final long COVER_WATCH_MS = 800;

    /** 看门狗：覆盖层丢失或被其它无障碍覆盖层压住时立即重加，抢回顶层。 */
    private final Runnable coverWatchdog = new Runnable() {
        @Override
        public void run() {
            if (coverView == null) return;
            if (SystemClock.elapsedRealtime() - coverAttachAt >= 600 && hasForeignOverlay()) {
                String over = topOverlayOwner();
                detachCover();
                attachCover();
                long now = System.currentTimeMillis();
                if (now - lastCoverLogAt > 30_000) {
                    lastCoverLogAt = now;
                    Prefs.addLog(AutoGrantService.this, "防御介入：防护层被"
                            + (over == null ? "未知窗口" : "「" + over + "」")
                            + "覆盖，已重新拉回顶层");
                }
            }
            coverHandler.postDelayed(this, COVER_WATCH_MS);
        }
    };

    /**
     * 是否存在"别人的"无障碍覆盖层。
     * 不依赖 getWindows() 的排序（不同 ROM 顺序不一致，判断方向容易搞反）——
     * 只要窗口列表里存在任何不属于疾风的 TYPE_ACCESSIBILITY_OVERLAY 窗口，
     * 就视为需要重新抢顶层；配合"禁用对方无障碍服务"从根上解决竞争。
     */
    private boolean hasForeignOverlay() {
        List<android.view.accessibility.AccessibilityWindowInfo> ws;
        try {
            ws = getWindows();
        } catch (Exception e) {
            return false; // 取不到窗口列表时不折腾
        }
        if (ws == null || ws.isEmpty()) return false;
        for (android.view.accessibility.AccessibilityWindowInfo w : ws) {
            if (w != null
                    && w.getType() == android.view.accessibility.AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY
                    && !isOwnOverlay(w)) {
                return true;
            }
        }
        return false;
    }

    private boolean isOwnOverlay(android.view.accessibility.AccessibilityWindowInfo w) {
        try {
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) return false;
            CharSequence p = root.getPackageName();
            return p != null && p.toString().equals(getPackageName());
        } catch (Exception e) {
            return false;
        }
    }

    /** 当前盖住防护层的覆盖层归属包名（追溯用），无则 null。 */
    private String topOverlayOwner() {
        try {
            for (android.view.accessibility.AccessibilityWindowInfo w : getWindows()) {
                if (w != null
                        && w.getType() == android.view.accessibility.AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY
                        && !isOwnOverlay(w)) {
                    AccessibilityNodeInfo root = w.getRoot();
                    if (root != null && root.getPackageName() != null) {
                        return root.getPackageName().toString();
                    }
                    return "未知";
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    // ---------- 常态 1 像素悬浮窗：实时在屏 + 被覆盖追溯 ----------
    // 需求：平常屏上只有一个像素点（几乎不可见），需要紧急覆盖时切换为紧急介入样式；
    // 随时检测是否被覆盖，被覆盖立即重新拉取并追溯覆盖者。

    private static final int DOT_SIZE = 1;
    private static final long DOT_WATCH_MS = 1000;
    private static final long ESCALATE_DEBOUNCE_MS = 60_000;

    private View dotView;
    private String lastCulprit = "";
    private long lastEscalateAt = 0;

    /** 启动 1 像素常态点（防护开启时由 ProtectionControl 调用）。 */
    public static void startDot() {
        final AutoGrantService s = instance;
        if (s == null) return;
        s.coverHandler.post(new Runnable() {
            @Override
            public void run() {
                s.attachDot();
                s.coverHandler.removeCallbacks(s.dotWatchdog);
                s.coverHandler.postDelayed(s.dotWatchdog, DOT_WATCH_MS);
            }
        });
    }

    /** 停止 1 像素常态点（关闭防护时调用）。 */
    public static void stopDot() {
        final AutoGrantService s = instance;
        if (s == null) return;
        s.coverHandler.post(new Runnable() {
            @Override
            public void run() {
                s.coverHandler.removeCallbacks(s.dotWatchdog);
                s.detachDot();
            }
        });
    }

    private void attachDot() {
        if (dotView != null) return;
        try {
            WindowManager wm = (WindowManager) getSystemService(Context.WINDOW_SERVICE);
            if (wm == null) return;
            View v = new View(this);
            v.setBackgroundColor(0x00000000); // 全透明：肉眼不可见
            WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                    DOT_SIZE, DOT_SIZE,
                    WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
                    WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
                            | WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                            | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    android.graphics.PixelFormat.TRANSLUCENT);
            lp.gravity = android.view.Gravity.TOP | android.view.Gravity.START;
            wm.addView(v, lp);
            dotView = v;
        } catch (Exception ignored) {
            dotView = null;
        }
    }

    private void detachDot() {
        if (dotView == null) return;
        try {
            WindowManager wm = (WindowManager) getSystemService(Context.WINDOW_SERVICE);
            if (wm != null) wm.removeView(dotView);
        } catch (Exception ignored) {
        }
        dotView = null;
    }

    /**
     * 常态点看门狗：每 2 秒确认一次——点丢失就重加；有其它无障碍覆盖层压在最顶层
     * 就重新拉取并追溯覆盖者，按模式升级处置（严格：全屏紧急介入 + 强制卸载；
     * 日常：重新拉取 + 冻结 + 消息提示）。
     */
    private final Runnable dotWatchdog = new Runnable() {
        @Override
        public void run() {
            if (!Prefs.isProtect(AutoGrantService.this)) {
                detachDot();
                return;
            }
            if (dotView == null) attachDot();
            if (hasForeignOverlay()) {
                // 被覆盖：先重新拉取（后加者居上），再按模式升级处置
                detachDot();
                attachDot();
                String culprit = topOverlayOwner();
                if (culprit != null && !culprit.isEmpty() && !"未知".equals(culprit)
                        && !culprit.equals(getPackageName())) {
                    escalate(culprit);
                }
            }
            coverHandler.postDelayed(this, DOT_WATCH_MS);
        }
    };

    // ---------- 窗口层级变化事件：立即抢顶层（不等看门狗轮询） ----------

    private long lastWindowReaction = 0;

    private final Runnable windowCheck = new Runnable() {
        @Override
        public void run() {
            long now = SystemClock.elapsedRealtime();
            if (now - lastWindowReaction < 300) return; // 事件风暴去抖
            if (!hasForeignOverlay()) return;
            lastWindowReaction = now;
            if (coverView != null) {
                detachCover();
                attachCover();
            }
            if (dotView != null) {
                detachDot();
                attachDot();
            }
            String culprit = topOverlayOwner();
            if (dotView != null && culprit != null && !culprit.isEmpty()
                    && !"未知".equals(culprit) && !culprit.equals(getPackageName())) {
                escalate(culprit);
            }
        }
    };

    /** 覆盖者追溯与升级处置（评估较重，丢后台线程）。 */
    private void escalate(final String culprit) {
        long now = SystemClock.elapsedRealtime();
        if (culprit.equals(lastCulprit) && now - lastEscalateAt < ESCALATE_DEBOUNCE_MS) return;
        if (MonitorEngine.isHomeDefault(this, culprit) || Prefs.isWhitelisted(this, culprit)) return;
        lastCulprit = culprit;
        lastEscalateAt = now;

        final Context app = getApplicationContext();
        EXECUTOR.execute(new Runnable() {
            @Override
            public void run() {
                try {
                MonitorEngine.AppRisk risk = MonitorEngine.assess(app, culprit);
                String label = risk != null ? risk.label : culprit;
                Prefs.addLog(app, "防护层被「" + label + "」覆盖，已重新拉取并追溯（"
                        + Prefs.getMode(app) + "模式）");

                // 两个模式处置动作完全一致（仅阈值不同）：先停用它的无障碍（断掉覆盖层与
                // 读屏能力），再全屏紧急介入并强制卸载
                ShizukuShell.disableAccessibility(app, culprit);
                AutoGrantService.showDefenseCover("紧急介入",
                        "检测到「" + label + "」覆盖防护层，已停用其无障碍服务、全屏接管并强制卸载该应用。");
                MonitorEngine.forceUninstall(app, culprit, label);
                notifyEvent("紧急介入：已强制卸载覆盖者",
                        "「" + label + "」覆盖了疾风的防护层，已强制卸载。");
                } catch (Throwable t) {
                    // 线程内未捕获异常会杀死整个进程 → 系统无障碍设置页显示"此服务出现故障"，
                    // 这里统一兜住，保证防护服务不因一次异常评估而整体崩溃。
                    Prefs.addLog(app, "防护层追溯处置异常：" + t);
                }
            }
        });
    }

    /** 发送一条高优先级通知（处置消息提示）。 */
    static void notifyEvent(String title, String text) {
        AutoGrantService s = instance;
        if (s == null) return;
        try {
            NotificationManager nm = s.getSystemService(NotificationManager.class);
            if (nm == null) return;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                NotificationChannel ch = new NotificationChannel(
                        "alert_high", "风险告警", NotificationManager.IMPORTANCE_HIGH);
                nm.createNotificationChannel(ch);
            }
            Notification.Builder n = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                    ? new Notification.Builder(s, "alert_high")
                    : new Notification.Builder(s);
            n.setSmallIcon(android.R.drawable.ic_dialog_alert)
                    .setContentTitle("疾风反病毒 · " + title)
                    .setContentText(text)
                    .setStyle(new Notification.BigTextStyle().bigText(text))
                    .setAutoCancel(true);
            nm.notify(("ev-" + text).hashCode(), n.build());
        } catch (Exception ignored) {
        }
    }

    // ---------- 前台应用盯梢（供真 OCR 路径做误报闸门） ----------

    private static volatile String lastFgPkg = "";

    /** 当前前台包名（无障碍跟踪；未开启无障碍时可能为空串）。 */
    public static String currentFgPkg() {
        return lastFgPkg;
    }

    /**
     * 真 OCR 路径处置闸门（锁机文字识别结果是否处置）：
     *  - 可疑名单缓存为空（冷启动）→ 未知放行；
     *  - 前台应用在可疑名单（评分>0，灰名单+高风险）→ 放行。真锁机弹全屏锁时前台
     *    必然是它自己，而有图标的 Lua 锁机（如 DY直装）不是"无图标/管理员/侧载/确诊"
     *    四类高危形态，按旧闸门会被整体挡死——2026-10-11 实测漏检的根因之一；
     *  - 前台是正常应用（评分 0，如视频/浏览器）或未知（无障碍未开）→ 仅当识别文本
     *    达到"两条强特征相互印证"（≥200%）才处置，防止看锁机讲解视频误冻结。
     *    兜底路径处置时不会误冻前台本身：正常应用不进 LockwareResponder 的冻结目标。
     */
    private static final int OCR_STRONG_CONFIRM = 200;

    public static boolean shouldHandleOcr(int confidence) {
        if (suspectCache.isEmpty()) return true;
        if (!lastFgPkg.isEmpty() && suspectCache.contains(lastFgPkg)) return true;
        return confidence >= OCR_STRONG_CONFIRM;
    }

    private void trackForeground(AccessibilityEvent event) {
        CharSequence pkgCs = event.getPackageName();
        if (pkgCs == null) return;
        String pkg = pkgCs.toString();
        String prev = lastFgPkg;
        lastFgPkg = pkg;
        if (!pkg.isEmpty() && !pkg.equals(prev)) {
            // 多步主防：前台切换事件入链（内部 2s 去抖 + 60s 窗口抖动检测）
            BehaviorChain.record(this, pkg, BehaviorChain.EVT_FOREGROUND);
            maybeWarnHighRiskFg(pkg);
        }
    }

    // ---------- 高危应用前台告警（对标游龙黑名单启动告警的最小版） ----------

    private static final long FG_WARN_DEBOUNCE_MS = 60_000;
    private static final Map<String, Long> LAST_FG_WARN = new HashMap<>();

    /**
     * 前台切到"评分过当前模式阈值但尚未被处置"的应用时立即发高优先级通知+写日志：
     * 日常模式对有图标的高风险应用只记录不动手，此前这类应用运行时用户毫无感知；
     * 本告警补上这段风险可见性空档。同包 60 秒去抖，评估在后台线程执行。
     */
    private void maybeWarnHighRiskFg(final String pkg) {
        final Context c = this;
        if (!Prefs.isProtect(c) || !Prefs.isMonitor(c)) return;
        if (pkg.equals(c.getPackageName())) return;
        Long last = LAST_FG_WARN.get(pkg);
        long now = SystemClock.elapsedRealtime();
        if (last != null && now - last < FG_WARN_DEBOUNCE_MS) return;
        EXECUTOR.execute(new Runnable() {
            @Override
            public void run() {
                try {
                MonitorEngine.AppRisk risk = MonitorEngine.assess(c, pkg);
                if (risk == null || !risk.risk || risk.homeDefault) return;
                int threshold = Prefs.isStrict(c)
                        ? MonitorEngine.STRICT_RISK_THRESHOLD
                        : MonitorEngine.DAILY_RISK_THRESHOLD;
                // 黑名单应用已在评估层强制 risk=true，评分可低于阈值，同样要告警
                if (risk.score < threshold && !risk.blacklisted) return;
                LAST_FG_WARN.put(pkg, SystemClock.elapsedRealtime());
                Prefs.addLog(c, "【前台告警】高风险应用「" + risk.label + "」正在运行（评分 "
                        + risk.score + "：" + risk.reasons + "），建议手动切断权限或卸载");
                notifyHighRisk(risk);
                } catch (Throwable t) {
                    Prefs.addLog(c, "前台告警异常：" + t);
                }
            }
        });
    }

    private void notifyHighRisk(MonitorEngine.AppRisk risk) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    "alert_high", "风险告警", NotificationManager.IMPORTANCE_HIGH);
            getSystemService(NotificationManager.class).createNotificationChannel(ch);
        }
        String full = "「" + risk.label + "」评分 " + risk.score + "：" + risk.reasons
                + "。可在「行为与权限监控」切断其权限，或卸载该应用";
        Notification.Builder n = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, "alert_high")
                : new Notification.Builder(this);
        n.setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("疾风反病毒 · 高风险应用正在运行")
                .setContentText("「" + risk.label + "」评分 " + risk.score + "，建议切断或卸载")
                .setStyle(new Notification.BigTextStyle().bigText(full))
                .setAutoCancel(true);
        getSystemService(NotificationManager.class).notify(("fg-" + risk.pkg).hashCode(), n.build());
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        int type = event.getEventType();
        if (type == AccessibilityEvent.TYPE_WINDOWS_CHANGED) {
            // 窗口层级/增删变化：立即检查是否被别的无障碍覆盖层压住并抢回顶层
            coverHandler.removeCallbacks(windowCheck);
            coverHandler.postDelayed(windowCheck, 150);
            return;
        }
        if (type != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
                && type != AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED) {
            return;
        }
        // 前台应用盯梢（真 OCR 路径的误报闸门数据源）
        trackForeground(event);

        // 锁机病毒防护：全屏覆盖窗检测（话术检测已全量改为真 OCR，不再走读屏）
        watchLockCover();

        CharSequence pkg = event.getPackageName();
        if (pkg == null || !WATCHED.contains(pkg.toString())) {
            return;
        }
        AccessibilityNodeInfo root = getRootInActiveWindow();
        if (root == null) {
            return;
        }
        for (String text : CONFIRM_TEXTS) {
            java.util.List<AccessibilityNodeInfo> nodes = root.findAccessibilityNodeInfosByText(text);
            if (nodes == null) continue;
            for (AccessibilityNodeInfo n : nodes) {
                if (clickNode(n)) {
                    return;
                }
            }
        }
    }

    // ---------- OCR 监控（锁机病毒防护） ----------

    /** 可疑应用缓存：评分 >0 的全部应用（灰名单 + 高风险）。60 秒刷新。 */
    private static final long GRAY_TTL_MS = 60_000;
    private static volatile java.util.Set<String> suspectCache =
            new java.util.HashSet<>();
    private static volatile long grayStamp = 0;
    private static volatile long grayRefreshAt = 0;

    /**
     * 无话术锁机的全屏覆盖窗检测（话术检测已全量改为真 OCR——OcrCaptureService，
     * 不再走无障碍读屏文字）。触发门槛：当前前台是可疑应用（评分 >0），且窗口
     * 列表中有覆盖屏幕 ≥92%、读不到内容（或归属就是它自己）的窗口——纯黑屏/纯图
     * 压屏锁机没有任何文字，读屏与 OCR 原理上都读不到。两种病毒判断条件命中一条
     * 即拦截：真 OCR 话术命中，或本覆盖窗特征命中。
     */
    private static final long COVER_CHECK_MIN_INTERVAL_MS = 500;
    private long lastCoverCheckAt;

    private void watchLockCover() {
        if (!Prefs.isOcr(this)) return;

        String fgPkg = lastFgPkg;
        if (fgPkg.isEmpty() || fgPkg.equals(getPackageName())) return;
        if (!isSuspect(fgPkg)) return;

        long nowMs = SystemClock.elapsedRealtime();
        if (nowMs - lastCoverCheckAt < COVER_CHECK_MIN_INTERVAL_MS) return;
        lastCoverCheckAt = nowMs;

        List<android.view.accessibility.AccessibilityWindowInfo> windows;
        try {
            windows = getWindows();
        } catch (Exception ignored) {
            return; // 个别 ROM 对 getWindows 抛异常：本路径没有窗口信息可判
        }
        if (windows == null || windows.isEmpty()) return;

        long now = System.currentTimeMillis();
        Long last = LAST_HIT.get(fgPkg);
        if (last != null && now - last < HIT_DEBOUNCE_MS) return;

        // ① 有话术：可疑前台的全屏窗口能读到文字 → 直接用读屏文字判定。
        // 这是"有话术锁机"的本地快路径：录屏 OCR 未授权/未就绪时也能正确归类为话术命中，
        // 不再被下面的"无话术覆盖窗"逻辑抢先误判成无话术。
        String screenText = readableFullscreenText(windows, fgPkg);
        if (screenText != null) {
            COVER_SINCE.remove(fgPkg);
            int confidence = LockwareDetector.confidence(screenText);
            if (confidence >= LockwareDetector.threshold(this)) {
                LAST_HIT.put(fgPkg, now);
                final Context app = getApplicationContext();
                final int conf = confidence;
                EXECUTOR.execute(new Runnable() {
                    @Override
                    public void run() {
                        LockwareResponder.handle(app, fgPkg, conf);
                    }
                });
            }
            // 读到文字但未达阈值：交给真 OCR 继续识别（可能有位图文字），不按无话术处理
            return;
        }

        // ② 无话术：完整读不到任何内容的 ≥92% 全屏覆盖窗（纯黑屏/纯图压屏）
        if (!hasTextlessFullscreenCover(windows, fgPkg)) {
            COVER_SINCE.remove(fgPkg);
            return;
        }
        // 先让真 OCR 有机会识别位图文字（它 2 秒采一帧）：只有覆盖窗持续存在
        // 3 秒仍没有任何话术命中，才按"无话术锁机"处置——避免把有话术的锁机
        // 抢先误判成无话术。
        Long since = COVER_SINCE.get(fgPkg);
        long nowUptime = SystemClock.elapsedRealtime();
        if (since == null) {
            COVER_SINCE.put(fgPkg, nowUptime);
            return;
        }
        if (nowUptime - since < COVER_CONFIRM_DELAY_MS) return;
        COVER_SINCE.remove(fgPkg);

        LAST_HIT.put(fgPkg, now);
        final Context app = getApplicationContext();
        EXECUTOR.execute(new Runnable() {
            @Override
            public void run() {
                LockwareResponder.handleCover(app, fgPkg);
            }
        });
    }

    /** 无话术覆盖窗的确认前等待（给 OCR 采集帧识别留出机会）。 */
    private static final long COVER_CONFIRM_DELAY_MS = 3000;
    /** 每个可疑包首次看到无话术全屏覆盖窗的时间点。 */
    private static final Map<String, Long> COVER_SINCE = new HashMap<>();

    /** 全屏读屏文字的采集上限：防止极端页面把事件线程拖慢。 */
    private static final int MAX_TEXT_NODES = 400;
    private static final int MAX_TEXT_DEPTH = 12;
    private static final int MAX_TEXT_CHARS = 2000;

    /**
     * 可疑前台应用的全屏窗口里可读到的文字；读不到/不足 4 字返回 null。
     * 只读当前可疑前台自己的全屏窗口，避免把系统锁屏/桌面的文字当病毒话术。
     */
    private String readableFullscreenText(
            List<android.view.accessibility.AccessibilityWindowInfo> windows, String fgPkg) {
        if (windows == null || windows.isEmpty()) return null;
        android.util.DisplayMetrics dm = getResources().getDisplayMetrics();
        long need = (long) dm.widthPixels * dm.heightPixels * 92 / 100;
        for (android.view.accessibility.AccessibilityWindowInfo w : windows) {
            if (w == null) continue;
            int type = w.getType();
            if (type == android.view.accessibility.AccessibilityWindowInfo.TYPE_INPUT_METHOD
                    || type == android.view.accessibility.AccessibilityWindowInfo.TYPE_SPLIT_SCREEN_DIVIDER) {
                continue;
            }
            android.graphics.Rect b = new android.graphics.Rect();
            w.getBoundsInScreen(b);
            if ((long) b.width() * b.height() < need) continue;
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) continue;
            CharSequence owner = root.getPackageName();
            if (owner == null || !owner.toString().equals(fgPkg)) continue;
            StringBuilder sb = new StringBuilder();
            collectText(root, sb, 0, new int[]{0});
            String text = sb.toString().trim();
            if (text.length() >= 4) return text;
        }
        return null;
    }

    /** 窗口子树里是否有可读文字（有则说明是"有话术"页面，不能按无话术覆盖窗处置）。 */
    private boolean windowHasReadableText(AccessibilityNodeInfo root) {
        StringBuilder sb = new StringBuilder();
        collectText(root, sb, 0, new int[]{0});
        return sb.toString().trim().length() >= 4;
    }

    private void collectText(AccessibilityNodeInfo node, StringBuilder sb, int depth, int[] visited) {
        if (node == null || depth > MAX_TEXT_DEPTH) return;
        if (visited[0] >= MAX_TEXT_NODES || sb.length() >= MAX_TEXT_CHARS) return;
        visited[0]++;
        CharSequence t = node.getText();
        if (t != null && t.length() > 0) sb.append(t).append(' ');
        CharSequence d = node.getContentDescription();
        if (d != null && d.length() > 0) sb.append(d).append(' ');
        for (int i = 0; i < node.getChildCount(); i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            if (child != null) collectText(child, sb, depth + 1, visited);
        }
    }

    /**
     * 无话术锁机的窗口覆盖特征（样本归纳）：锁机病毒常在锁机页面之上再叠一层覆盖
     * 屏幕 ≥92% 的窗口（纯黑屏/纯图，没有任何可读文字，文字特征原理上不可能命中）。
     * 收紧点：只有"读不到归属"或"归属就是当前可疑前台且子树完全没有可读文字"
     * 才算命中——有文字的全屏页一律不算（那是有话术页面，交给上面的读屏/OCR 判定）。
     * 输入法/分屏分割线窗口一律跳过。不满足返回 false，交给其他防线。
     */
    private boolean hasTextlessFullscreenCover(
            List<android.view.accessibility.AccessibilityWindowInfo> windows, String fgPkg) {
        if (windows == null || windows.isEmpty()) return false;
        android.util.DisplayMetrics dm = getResources().getDisplayMetrics();
        long need = (long) dm.widthPixels * dm.heightPixels * 92 / 100;
        for (android.view.accessibility.AccessibilityWindowInfo w : windows) {
            if (w == null) continue;
            int type = w.getType();
            if (type == android.view.accessibility.AccessibilityWindowInfo.TYPE_INPUT_METHOD
                    || type == android.view.accessibility.AccessibilityWindowInfo.TYPE_SPLIT_SCREEN_DIVIDER) {
                continue;
            }
            android.graphics.Rect b = new android.graphics.Rect();
            w.getBoundsInScreen(b);
            if ((long) b.width() * b.height() < need) continue;
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) return true; // 读不到内容的全屏窗：典型压屏覆盖层
            CharSequence owner = root.getPackageName();
            if (owner == null || owner.length() == 0) return true;
            if (!owner.toString().equals(fgPkg)) continue; // 别人的窗口不归本路径处置
            if (!windowHasReadableText(root)) return true; // 自己的窗口但完全读不到文字
        }
        return false;
    }

    private boolean isSuspect(String pkg) {
        long now = SystemClock.elapsedRealtime();
        if (now - grayStamp > GRAY_TTL_MS) {
            refreshSuspectsAsync(now);
        }
        return suspectCache.contains(pkg);
    }

    /** 模式切换后调用：可疑名单随阈值变化，立即失效重算。 */
    public static void invalidateGrayCache() {
        grayStamp = 0;
    }

    /** 后台刷新可疑名单（全量扫描较重，不在事件线程做；5 秒内不重复触发）。 */
    private void refreshSuspectsAsync(long now) {
        if (now - grayRefreshAt < 5_000) return;
        grayRefreshAt = now;
        final Context app = getApplicationContext();
        EXECUTOR.execute(new Runnable() {
            @Override
            public void run() {
                java.util.Set<String> s = new java.util.HashSet<>();
                try {
                    // 全部可疑应用：灰名单 + 高风险（真锁机多为高风险，
                    // 其悬浮窗权限吊销不掉，必须纳入锁机病毒防护监控范围）
                    for (MonitorEngine.AppRisk a : MonitorEngine.scan(app)) {
                        s.add(a.pkg);
                    }
                } catch (Exception ignored) {
                }
                suspectCache = s;
                grayStamp = SystemClock.elapsedRealtime();
            }
        });
    }

    // ---------- 自动安装/授权（原有功能） ----------

    private boolean clickNode(AccessibilityNodeInfo node) {
        if (node == null) return false;
        if (node.isClickable() && node.isEnabled() && node.isVisibleToUser()) {
            node.performAction(AccessibilityNodeInfo.ACTION_CLICK);
            return true;
        }
        return node.getParent() != null && clickNode(node.getParent());
    }

    @Override
    public void onInterrupt() {
    }

    @Override
    public void onDestroy() {
        instance = null;
        coverHandler.removeCallbacks(coverWatchdog);
        coverHandler.removeCallbacks(dotWatchdog);
        detachCover();
        detachDot();
        super.onDestroy();
    }
}
