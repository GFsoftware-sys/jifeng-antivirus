package com.claire.guard;

import android.os.Build;

import java.util.Locale;

/**
 * ROM 能力差异判断。
 *
 * <p>澎湃 OS（HyperOS 1/2/3）会限制第三方修改无障碍设置：通过
 * WRITE_SECURE_SETTINGS 直写时，写入者自己的无障碍服务可能被系统立即关闭，
 * 形成“开开又立马关上”的循环。因此需要准确识别 HyperOS，并交给
 * AccessibilityShield 的写回退避策略处理。</p>
 */
public final class DeviceCompat {

    private static Boolean hyperOs;
    private static Boolean hyperOs3;

    private DeviceCompat() {
    }

    /** 是否为小米澎湃 OS 全系（HyperOS 1/2/3）。 */
    public static boolean isHyperOs() {
        Boolean cached = hyperOs;
        if (cached != null) return cached;
        boolean value = false;
        try {
            String brand = (nullToEmpty(Build.BRAND) + " " + nullToEmpty(Build.MANUFACTURER))
                    .toLowerCase(Locale.ROOT);
            boolean xiaomi = brand.contains("xiaomi")
                    || brand.contains("redmi")
                    || brand.contains("poco");
            if (xiaomi && Build.VERSION.SDK_INT >= 33) {
                // HyperOS 的系统属性；不同版本可能只保留其中一个
                String prop = getSystemProperty("ro.mi.os.version.name");
                if (prop == null || prop.isEmpty()) {
                    prop = getSystemProperty("ro.miui.ui.version.name");
                }
                String fingerprint = (nullToEmpty(Build.DISPLAY) + " "
                        + nullToEmpty(Build.VERSION.INCREMENTAL) + " "
                        + nullToEmpty(Build.ID)).toUpperCase(Locale.ROOT);
                value = (prop != null && prop.toUpperCase(Locale.ROOT).startsWith("OS"))
                        || fingerprint.contains("HYPEROS")
                        || fingerprint.matches(".*OS[0-9]\\.[0-9].*")
                        || fingerprint.contains("V816")
                        || fingerprint.contains("V817");
            }
        } catch (Throwable ignored) {
        }
        hyperOs = value;
        return value;
    }

    /** HyperOS 3（Android 16）保留原有语义，用于更激进的限制提示。 */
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
                value = fingerprint.contains("OS3.")
                        || fingerprint.contains("HYPEROS")
                        || isHyperOs();
            }
        } catch (Throwable ignored) {
        }
        hyperOs3 = value;
        return value;
    }

    /** 读取系统属性：HyperOS 的版本名只在系统属性里可靠。 */
    private static String getSystemProperty(String key) {
        try {
            Class<?> clazz = Class.forName("android.os.SystemProperties");
            java.lang.reflect.Method get = clazz.getMethod("get", String.class);
            Object value = get.invoke(null, key);
            return value instanceof String ? (String) value : null;
        } catch (Throwable e) {
            return null;
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
