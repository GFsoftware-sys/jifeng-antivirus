package com.claire.guard;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;

import java.util.List;

/**
 * 默认白名单：首次完成引导时，把已安装的常用应用加入白名单，
 * 避免微信、QQ、输入法、系统桌面等被评分引擎误报。
 * 只添加设备上真实存在的包，不存在的跳过。
 */
public final class DefaultWhitelist {

    private static final String[] PACKAGES = {
            // 社交 / 支付 / 购物 / 内容
            "com.tencent.mm",
            "com.tencent.mobileqq",
            "com.tencent.tim",
            "com.eg.android.AlipayGphone",
            "com.taobao.taobao",
            "com.tmall.wireless",
            "com.jingdong.app.mall",
            "com.xunmeng.pinduoduo",
            "com.sina.weibo",
            "com.ss.android.ugc.aweme",
            "com.smile.gifmaker",
            "com.zhihu.android",
            "com.netease.cloudmusic",
            "com.tencent.qqmusic",
            // 输入法
            "com.sohu.inputmethod.sogou",
            "com.sohu.inputmethod.sogou.xiaomi",
            "com.baidu.input",
            "com.baidu.input_mi",
            "com.baidu.input_huawei",
            "com.iflytek.inputmethod",
            "com.iflytek.inputmethod.miui",
            "com.tencent.qqpinyin",
            "com.google.android.inputmethod.latin",
            // 系统 / 桌面 / 应用商店
            "com.android.settings",
            "com.android.systemui",
            "com.android.phone",
            "com.android.mms",
            "com.android.contacts",
            "com.android.dialer",
            "com.android.launcher3",
            "com.miui.home",
            "com.huawei.android.launcher",
            "com.oppo.launcher",
            "com.vivo.launcher",
            "com.sec.android.app.launcher",
            "com.google.android.apps.nexuslauncher",
            "com.android.vending",
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.miui.securitycenter",
            "com.miui.packageinstaller",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller"
    };

    /** 只应用一次；之后用户手动增删白名单不会被覆盖。 */
    public static void applyIfNeeded(Context c) {
        if (c == null || Prefs.isDefaultWhitelistApplied(c)) return;
        PackageManager pm = c.getPackageManager();
        int added = 0;
        for (String pkg : PACKAGES) {
            try {
                pm.getPackageInfo(pkg, 0);
                if (Prefs.addWhitelist(c, pkg)) added++;
            } catch (Throwable ignored) {
                // 未安装：跳过，不写入名单
            }
        }
        // 设备上实际安装的输入法与桌面：包名千差万别，按系统注册信息动态补白
        try {
            List<ResolveInfo> imes = pm.queryIntentServices(
                    new Intent("android.view.InputMethod"), 0);
            for (ResolveInfo ri : imes) {
                if (ri.serviceInfo != null
                        && Prefs.addWhitelist(c, ri.serviceInfo.packageName)) {
                    added++;
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            ResolveInfo home = pm.resolveActivity(
                    new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),
                    PackageManager.MATCH_DEFAULT_ONLY);
            if (home != null && home.activityInfo != null
                    && Prefs.addWhitelist(c, home.activityInfo.packageName)) {
                added++;
            }
        } catch (Throwable ignored) {
        }
        Prefs.markDefaultWhitelistApplied(c);
        Prefs.addLog(c, "默认白名单已应用：命中 " + added + " 个常用应用");
    }

    private DefaultWhitelist() {
    }
}
