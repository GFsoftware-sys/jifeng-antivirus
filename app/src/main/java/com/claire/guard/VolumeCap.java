package com.claire.guard;

import android.content.Context;
import android.media.AudioManager;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * 音量压制：紧急介入时不再一律静音，而是"检测音量，超过阈值立即压回"。
 *
 * 压制手段按用户要求走 adb shell（Shizuku）：`media volume --stream N --set X`
 * 直接把系统各音频流限制到阈值以内——锁机/骚扰病毒常绕过 AudioManager 反复把
 * 音量拉满，只有系统层命令能稳定压住；同时用本应用 AudioManager 先做一次即时
 * 压制（shell 通道未授权时仍有实际效果）。阈值在防护设置可调，默认 5%。
 *
 * 全部方法为阻塞调用，必须在后台线程执行（AudioManager + shell 两条通道）。
 */
public final class VolumeCap {

    /** 纳入压制的音频流：媒体/铃声/通知/闹钟/系统。 */
    private static final int[] STREAMS = {
            AudioManager.STREAM_MUSIC,
            AudioManager.STREAM_RING,
            AudioManager.STREAM_NOTIFICATION,
            AudioManager.STREAM_ALARM,
            AudioManager.STREAM_SYSTEM
    };

    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();

    /** 压制结果回调（主线程）。 */
    public interface Callback {
        void onDone(String report);
    }

    private VolumeCap() {
    }

    /** 异步压制一次（不在调用线程阻塞）。 */
    public static void capAsync(final Context c) {
        capAsync(c, null);
    }

    /** 异步压制一次，完成后在主线程回传报告文案。 */
    public static void capAsync(final Context c, final Callback cb) {
        final Context app = c.getApplicationContext();
        EXECUTOR.execute(new Runnable() {
            @Override
            public void run() {
                final String report = capNow(app);
                if (cb != null) {
                    new android.os.Handler(android.os.Looper.getMainLooper()).post(new Runnable() {
                        @Override
                        public void run() {
                            cb.onDone(report);
                        }
                    });
                }
            }
        });
    }

    /**
     * 立即压制：任一路音量百分比超过阈值就压回阈值（不超过的部分一律不动）。
     *
     * @return 人可读的处理报告（未超阈值时说明无需处理）
     */
    public static String capNow(Context c) {
        AudioManager am;
        try {
            am = (AudioManager) c.getSystemService(Context.AUDIO_SERVICE);
        } catch (Exception e) {
            return "音量服务不可用";
        }
        if (am == null) return "音量服务不可用";

        int cap = Prefs.getVolumeCap(c);
        StringBuilder changed = new StringBuilder();
        for (int stream : STREAMS) {
            int max, cur;
            try {
                max = am.getStreamMaxVolume(stream);
                cur = am.getStreamVolume(stream);
            } catch (Exception e) {
                continue;
            }
            if (max <= 0) continue;
            int percent = Math.round(cur * 100f / max);
            if (percent <= cap) continue;

            // 目标音量：阈值对应的档位（向下取整，保证不超过阈值）
            int target = (int) Math.floor(cap * max / 100.0);
            try {
                am.setStreamVolume(stream, target, 0);
            } catch (Exception ignored) {
            }
            // adb shell 通道：system_server 层再压一次，防止被上层反复拉回
            ShizukuShell.exec(c, "media volume --stream " + stream + " --set " + target);

            changed.append(streamName(stream)).append(" ").append(percent).append("%→")
                    .append(cap).append("% ");
        }
        if (changed.length() == 0) return "当前音量均在阈值 " + cap + "% 以内";
        String report = "已压制：" + changed.toString().trim()
                + "（阈值 " + cap + "%" + (ShizukuShell.ready() ? "，adb shell 通道已生效" : "，仅应用内通道") + "）";
        Prefs.addLog(c, "紧急介入音量压制：" + report);
        return report;
    }

    private static String streamName(int stream) {
        switch (stream) {
            case AudioManager.STREAM_MUSIC:
                return "媒体";
            case AudioManager.STREAM_RING:
                return "铃声";
            case AudioManager.STREAM_NOTIFICATION:
                return "通知";
            case AudioManager.STREAM_ALARM:
                return "闹钟";
            case AudioManager.STREAM_SYSTEM:
                return "系统";
            default:
                return String.valueOf(stream);
        }
    }
}
