package com.claire.guard;

import android.os.Build;

import java.util.Locale;

/**
 * ROM 能力差异判断。
 *
 * <p>HyperOS 3（小米 Android 16）会拦截第三方通过 WRITE_SECURE_SETTINGS
 * 修改无障碍设置：写入者自己的无障碍服务会被系统立即关闭，形成
 * “开开又立马关上”的循环。因此在 HyperOS 3 上必须停止一切自动写回，
 * 只保留 pm enable 组件级恢复。</p>
 */
public final class DeviceCompat {

    private static Boolean hyperOs3;

    private DeviceCompat() {
    }

    public static boolean isHyperOs3() {
        Boolean cached = hyperOs3;
        if (cached != null) return cached;
        boolean value = false;
        try {
            if (Build.VERSION.SDK_INT >= 36) {
                String fingerprint = (nullToEmpty(Build.DISPLAY) + " "
                        + nullToEmpty(Build.VERSION.INCREMENTAL) + " "
                        + nullToEmpty(Build.ID)).toUpperCase(Locale.ROOT);
                // HyperOS 3 的 Build.DISPLAY 形如 OS3.0.303.0.WNC...
                value = fingerprint.contains("OS3.") || fingerprint.contains("HYPEROS");
            }
        } catch (Throwable ignored) {
        }
        hyperOs3 = value;
        return value;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
