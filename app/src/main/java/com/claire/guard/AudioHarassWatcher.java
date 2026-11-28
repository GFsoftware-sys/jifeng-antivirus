package com.claire.guard;

import android.content.Context;
import android.media.AudioManager;
import android.os.Handler;
import android.os.SystemClock;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * 音频骚扰锁机行为监测（O泡果奶家族的运行时兜底）。
 *
 * 该家族的恶意行为：循环播放音频 + 每 500ms 把媒体音量强制钉回最大值——
 * 屏幕上没有任何锁机文字（OCR/无障碍链路原理上不可能命中），声明的唯一权限
 * MODIFY_AUDIO_SETTINGS 也不在任何评分清单里（静态评分为 0）。唯一可观测的
 * 行为特征就是"用户调低音量后瞬间被强制拉回最大"的反复拉锯。
 *
 * 检测模型（借鉴行为杀软的"音量钉死"启发式，仅用公开 API 自行实现）：
 *  - 500ms 轮询 STREAM_MUSIC 音量；低于 max-2 记为"被调低"时刻；
 *  - 3 秒内又回到 max-1 以上 → 记一次"拉回"命中；
 *  - 20 秒窗口内 ≥4 次拉回 + 系统正在播放音频（isMusicActive）→ 判定音频骚扰；
 *  - 处置：冻结/结束前台应用（AccessibilityService 跟踪的前台包；未知时仅记录提示）。
 *
 * 正常用户永远不会触发：调低音量不会被任何正常应用瞬间拉回，更不会反复发生；
 * 音量键调低后回落不满足"3 秒内回到最大"。
 */
public final class AudioHarassWatcher {

    /** 轮询间隔，与 O泡果奶 500ms 钉回周期同量级。 */
    private static final long POLL_INTERVAL_MS = 500;
    /** 视为"调到最大"的容差（避免音量曲线/增益钳位的边缘抖动）。 */
    private static final int MAX_TOLERANCE = 1;
    /** "调低 → 被拉回"判定的时间上限。 */
    private static final long BOUNCE_WINDOW_MS = 3000;
    /** 命中窗口与次数：20 秒内 4 次拉锯。 */
    private static final long HIT_WINDOW_MS = 20_000;
    private static final int HIT_LIMIT = 4;
    /** 同一前台包的处置去抖。 */
    private static final long RESPOND_DEBOUNCE_MS = 60_000;

    private final Context app;
    private final Handler handler;
    private final AudioManager audio;
    private boolean running = false;
    private boolean armed = false;
    private long loweredAt = 0;
    private final List<Long> hits = new ArrayList<>();
    private final java.util.Map<String, Long> lastRespond = new java.util.HashMap<>();

    private final Runnable poll = new Runnable() {
        @Override
        public void run() {
            if (!running) return;
            try {
                tick();
            } catch (Exception ignored) {
            }
            handler.postDelayed(this, POLL_INTERVAL_MS);
        }
    };

    private AudioHarassWatcher(Context app) {
        this.app = app.getApplicationContext();
        this.handler = new Handler();
        this.audio = (AudioManager) this.app.getSystemService(Context.AUDIO_SERVICE);
    }

    private static AudioHarassWatcher instance;

    /** MonitorService 启停时调用（行为监控开关联动）。 */
    public static synchronized void start(Context c) {
        if (instance == null) instance = new AudioHarassWatcher(c);
        instance.startInternal();
    }

    public static synchronized void stop() {
        if (instance != null) instance.stopInternal();
    }

    private synchronized void startInternal() {
        if (running || audio == null) return;
        running = true;
        handler.post(poll);
    }

    private synchronized void stopInternal() {
        running = false;
        handler.removeCallbacks(poll);
    }

    private void tick() {
        if (!Prefs.isMonitor(app)) return;
        int max = audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
        if (max <= 0) return;
        int vol = audio.getStreamVolume(AudioManager.STREAM_MUSIC);
        long now = SystemClock.elapsedRealtime();

        if (vol <= max - 1 - MAX_TOLERANCE) {
            // 音量被调低（正常场景：用户按音量键/滑块）
            if (!armed) {
                armed = true;
                loweredAt = now;
            }
            return;
        }
        if (!armed || vol < max - MAX_TOLERANCE) return;
        armed = false;
        // 调低后 3 秒内被拉回最大 —— 记一次命中
        if (now - loweredAt > BOUNCE_WINDOW_MS) return;
        hits.add(now);

        Iterator<Long> it = hits.iterator();
        while (it.hasNext()) {
            if (now - it.next() > HIT_WINDOW_MS) it.remove();
        }
        if (hits.size() < HIT_LIMIT) return;
        hits.clear();

        String fg = AutoGrantService.currentFgPkg();
        respond(fg);
    }

    private void respond(final String fgPkg) {
        long now = System.currentTimeMillis();
        String key = fgPkg == null ? "" : fgPkg;
        Long last = lastRespond.get(key);
        if (last != null && now - last < RESPOND_DEBOUNCE_MS) return;
        lastRespond.put(key, now);

        boolean musicActive;
        try {
            musicActive = audio.isMusicActive();
        } catch (Exception e) {
            return;
        }
        if (!musicActive) return;

        // 多步主防：音量强拉骚扰入链（O泡果奶 静态 0 分，靠"悬浮窗→骚扰"链升风险）
        if (fgPkg != null && !fgPkg.isEmpty()) {
            BehaviorChain.record(app, fgPkg, BehaviorChain.EVT_VOLUME_HARASS);
        }

        final String label = describe(fgPkg);
        if (fgPkg == null || fgPkg.isEmpty() || !MonitorEngine.isFreezeCandidate(app, fgPkg)) {
            // 前台未知（无障碍未开）：无法自动定位，记录并弹窗提示人工处置
            Prefs.addLog(app, "音频骚扰防护：检测到媒体音量被反复强制拉回最大（"
                    + HIT_LIMIT + " 次/" + (HIT_WINDOW_MS / 1000) + " 秒），前台应用未知。"
                    + "请立即检查正在播放声音的应用并卸载，或开启疾风的无障碍开关以便自动处置");
            AlertHelper.show(app, "疾风反病毒 · 音频骚扰锁机警告",
                    "检测到媒体音量被反复强制拉回最大值——这是 O泡果奶 类音频骚扰锁机病毒的典型行为。\n\n"
                            + "当前无法定位前台应用（未开启无障碍）。请结束正在播放声音的应用；"
                            + "开启疾风的无障碍开关后可自动冻结处置。",
                    null);
            return;
        }

        // 处置：Shizuku 直跑冻结（冻结后 Lua/原生锁机界面一并失效），失败杀进程
        final int conf = HIT_LIMIT;
        new Thread(new Runnable() {
            @Override
            public void run() {
                if (ShizukuShell.disableUser(app, fgPkg)) {
                    Prefs.addFrozenApps(app, java.util.Collections.singletonList(fgPkg));
                    Prefs.addLog(app, "音频骚扰防护：检测到「" + label
                            + "」反复把媒体音量强制钉回最大（置信度 " + conf + " 次拉锯），已冻结。"
                            + "确认无害可回主界面「一键解冻全部」");
                    AlertHelper.show(app, "疾风反病毒 · 音频骚扰锁机已拦截",
                            "检测到「" + label + "」反复将媒体音量强制拉回最大值"
                                    + "（O泡果奶 类音频骚扰锁机行为），已立即冻结。\n\n"
                                    + "被冻结的应用无法继续播放/骚扰。确认无毒后可回主界面解冻；"
                                    + "建议直接卸载该应用。",
                            fgPkg);
                } else {
                    MonitorEngine.killProcess(app, fgPkg);
                    Prefs.addLog(app, "音频骚扰防护：检测到「" + label
                            + "」反复把媒体音量强制钉回最大，冻结失败（Shizuku 通道），已终止其进程");
                    AlertHelper.show(app, "疾风反病毒 · 音频骚扰锁机已拦截",
                            "检测到「" + label + "」反复将媒体音量强制拉回最大值，已终止其进程。\n\n"
                                    + "冻结失败（Shizuku 通道不可用），如再次发作建议直接卸载。",
                            fgPkg);
                }
            }
        }, "audio-freeze").start();
    }

    private String describe(String pkg) {
        if (pkg == null || pkg.isEmpty()) return "未知应用";
        try {
            return app.getPackageManager().getApplicationLabel(
                    app.getPackageManager().getApplicationInfo(pkg, 0)).toString() + "（" + pkg + "）";
        } catch (Exception e) {
            return pkg;
        }
    }
}
