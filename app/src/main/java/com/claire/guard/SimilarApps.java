package com.claire.guard;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

import java.util.ArrayList;
import java.util.List;

/**
 * 同类安全软件检测。
 *
 * 名单来自比赛报名包，疾风自身（com.claire.guard）已排除。
 * 同时运行多个安全软件会互相拦截、争夺无障碍与设备管理员，
 * 引导页检测到后提示用户卸载。
 */
public final class SimilarApps {

    private static final String[] PACKAGES = {
            "com.youlong.tool",
            "com.latools.app",
            "mio.lock.kill",
            "com.warning.shieldcore",
            "com.xiaoshan.antivirus",
            "com.nianfan.tool"
    };

    public static final class App {
        public final String pkg;
        public final String label;

        App(String pkg, String label) {
            this.pkg = pkg;
            this.label = label;
        }
    }

    public static List<App> findInstalled(Context c) {
        List<App> result = new ArrayList<>();
        if (c == null) return result;
        PackageManager pm = c.getPackageManager();
        for (String pkg : PACKAGES) {
            if (pkg.equals(c.getPackageName())) continue;
            try {
                ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                String label = ai.loadLabel(pm).toString();
                result.add(new App(pkg, label));
            } catch (Throwable ignored) {
            }
        }
        return result;
    }

    private SimilarApps() {
    }
}
