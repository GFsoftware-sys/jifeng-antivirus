package com.claire.guard;

import android.app.ActivityManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Build;
import android.provider.Settings;

import com.rosan.dhizuku.api.Dhizuku;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class MonitorEngine {

    public static final String[] DANGEROUS = {
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_CALL_LOG",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_CALENDAR",
            "android.permission.BODY_SENSORS",
            "android.permission.GET_ACCOUNTS",
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_MEDIA_AUDIO"
    };

    private static final int PKG_FLAGS = PackageManager.GET_PERMISSIONS
            | PackageManager.GET_ACTIVITIES
            | PackageManager.GET_SERVICES
            | PackageManager.GET_RECEIVERS
            | PackageManager.GET_PROVIDERS;

    private static final String PERM_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE";
    private static final String PERM_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN";
    private static final String PERM_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW";
    private static final String PERM_BOOT = "android.permission.RECEIVE_BOOT_COMPLETED";
    private static final String PERM_BATTERY = "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS";
    private static final String PERM_FGS_CAMERA = "android.permission.FOREGROUND_SERVICE_CAMERA";
    private static final String PERM_FGS_MIC = "android.permission.FOREGROUND_SERVICE_MICROPHONE";
    private static final String PERM_CAMERA = "android.permission.CAMERA";
    private static final String PERM_MIC = "android.permission.RECORD_AUDIO";
    private static final String PERM_MANAGE_STORAGE = "android.permission.MANAGE_EXTERNAL_STORAGE";
    private static final List<String> DATA_PERMS = Arrays.asList(
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.READ_CONTACTS",
            "android.permission.GET_ACCOUNTS",
            "android.permission.READ_CALL_LOG",
            "android.permission.READ_PHONE_STATE"
    );

    /** 日常模式风险判定阈值：偏高，误报率低。 */
    public static final int DAILY_RISK_THRESHOLD = 7;
    /** 严格模式风险判定阈值：灵敏，误报率会提高。 */
    public static final int STRICT_RISK_THRESHOLD = 4;
    private static final int SCORE_SIGNATURE = 100;
    /** 无签名确诊组合：特征组合本身已排除正当应用场景，命中即确诊（任何模式立即处置）。 */
    private static final int SCORE_HEURISTIC_CONFIRM = 90;
    private static final int SCORE_ACCESSIBILITY = 3;
    private static final int SCORE_DEVICE_ADMIN = 2;
    private static final int SCORE_OVERLAY = 1;
    private static final int SCORE_NO_LAUNCHER = 1;
    private static final int SCORE_RECENT = 1;
    private static final int SCORE_DATA_ACCESS = 1;
    private static final int SCORE_PERM_SPAM = 1;
    private static final int SCORE_SPY_COMBO = 3;
    private static final int SCORE_SILENT_FGS = 2;
    private static final int SCORE_HIDDEN_PERSIST = 2;
    private static final int SCORE_BATTERY_WHITELIST = 1;
    /** 母体投放特征：经 ADB/shell（com.android.shell）侧载且无图标 —— 母体用 pm install 投放子病毒。 */
    private static final int SCORE_SHELL_SIDELOAD = 3;
    /** 母体驱动端点特征：无图标应用暴露 ContentProvider 且申请摄像头/麦克风 —— System Service 样本 .bridge 桥的泛化。 */
    private static final int SCORE_HIDDEN_BRIDGE = 3;
    /** Lua 生成器框架组合（锁机生成器载体）：AndroLua 框架 + 悬浮窗/静默安装能力。 */
    private static final int SCORE_LUA_FRAMEWORK = 4;
    /** Shizuku shell 执行能力：可绕过系统权限直接 pm/am 操作（「终末神明Plus」的核心能力）。 */
    private static final int SCORE_SHIZUKU = 4;
    /** 第三代锁机主形态（仅严格模式加成）：有图标 + 设备管理员 + 悬浮窗 + 无障碍。
     *  静态 3+2+1=6 分够不上日常阈值 7，日常模式维持"只记录不动手"的低误报行为；
     *  严格模式（用户主动选择灵敏）追加 +4 越过阈值即自动强处置。 */
    private static final int SCORE_LAUNCHER_ABUSE = 4;
    private static final String INSTALLER_SHELL = "com.android.shell";
    private static final int PERM_SPAM_LIMIT = 10;
    private static final long RECENT_WINDOW_MS = 14L * 24 * 60 * 60 * 1000;

    private MonitorEngine() {
    }

    public static class AppRisk {
        public final String label;
        public final String pkg;
        public final int granted;
        public final int score;
        public final boolean risk;
        public final List<String> reasons;
        /** 签名确诊时为 "家族名 ｜ 证据"，否则 null。 */
        public final String signature;
        /**
         * 确诊（签名命中，或无签名但命中确诊组合规则）。确诊应用在任何模式下
         * 都走自动强处置（吊销+摘管理员+隐藏+断进程+防御介入覆盖）。
         */
        public final boolean confirmed;
        /** 是否无桌面图标（隐藏应用）。日常模式的智能识别信号：隐藏+高风险即杀。 */
        public final boolean hidden;
        /** 是否为当前默认桌面（HOME）。强杀默认桌面会导致系统无桌面可用，禁止自动处置。 */
        public final boolean homeDefault;
        /** 用户黑名单命中。拉黑 = 用户确认威胁，无视评分直接判高风险，两模式都自动拦截。 */
        public final boolean blacklisted;
        /** 第三代锁机主形态：有桌面图标 + 设备管理员 + 悬浮窗 + 无障碍（DY直装类带图标锁机）。
         *  严格模式加分越过阈值后即满足 risk；日常模式不动手只记录（低误报策略）。 */
        public final boolean launcherAbuse;

        AppRisk(String label, String pkg, int granted, int score, boolean risk,
                List<String> reasons, String signature, boolean homeDefault, boolean confirmed,
                boolean hidden, boolean blacklisted) {
            this(label, pkg, granted, score, risk, reasons, signature, homeDefault, confirmed,
                    hidden, blacklisted, false);
        }

        AppRisk(String label, String pkg, int granted, int score, boolean risk,
                List<String> reasons, String signature, boolean homeDefault, boolean confirmed,
                boolean hidden, boolean blacklisted, boolean launcherAbuse) {
            this.label = label;
            this.pkg = pkg;
            this.granted = granted;
            this.score = score;
            this.risk = risk;
            this.reasons = reasons;
            this.signature = signature;
            this.homeDefault = homeDefault;
            this.confirmed = confirmed;
            this.hidden = hidden;
            this.blacklisted = blacklisted;
            this.launcherAbuse = launcherAbuse;
        }

        AppRisk(String label, String pkg, int granted, int score, boolean risk, List<String> reasons) {
            this(label, pkg, granted, score, risk, reasons, null, false, false, false, false);
        }

        public String rowText() {
            StringBuilder sb = new StringBuilder();
            if (confirmed) sb.append("【确诊】");
            if (blacklisted) sb.append("【黑名单】");
            sb.append(label).append(" · 评分 ").append(score)
                    .append(risk ? " · 高风险" : "");
            if (homeDefault) sb.append(" · 默认桌面");
            if (signature != null) {
                sb.append("\n").append(signature);
            } else if (!reasons.isEmpty()) {
                sb.append("\n").append(join(reasons));
            }
            return sb.toString();
        }
    }

    public static boolean isDhizukuReady(Context c) {
        // 只看 Dhizuku 自身的授权状态。真机实测：Dhizuku 显示"已激活"时
        // isDeviceOwnerApp("com.rosan.dhizuku") 仍可能返回 false（ROM/Dhizuku 实现差异），
        // 用它判断会造成"Dhizuku 已激活、疾风显示未激活"的误判。
        // 设备主人操作是否真的可用，由 FreezeClient 的实际绑定/执行结果决定并写入日志。
        try {
            return Dhizuku.init(c) && Dhizuku.isPermissionGranted();
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 启发式与签名融合的评分模型：
     * 1. 签名库（SignatureDB，来自真实样本拆包）命中 → 直接确诊，评分 100；
     * 2. 滥用行为特征（无障碍滥用、设备管理员防卸载、悬浮窗覆盖、隐藏图标、新装、隐私数据触达）；
     * 3. 行为组合启发式（System Service 样本还原出的间谍软件组合）：
     *    窃密组合（摄像头+麦克风+存储）、隐秘前台服务类型（摄像头/麦克风）、
     *    无图标+开机自启持久化、电池白名单申请。
     * 无任何特征的应用直接不进入结果，从源头消除误杀。
     */
    public static List<AppRisk> scan(Context c) {
        List<AppRisk> out = new ArrayList<>();
        PackageManager pm = c.getPackageManager();
        List<PackageInfo> pkgs = pm.getInstalledPackages(PKG_FLAGS);
        long now = System.currentTimeMillis();

        for (PackageInfo pi : pkgs) {
            // 白名单：加白应用被自动防护整体跳过（不评分/不进结果 → 不查杀不冻结）
            if (Prefs.isWhitelisted(c, pi.packageName)) continue;
            AppRisk risk = assess(c, pi, now);
            if (risk != null) out.add(risk);
        }
        return out;
    }

    /** 按包名评估（安装监听用），未安装、已加白或无特征返回 null。 */
    public static AppRisk assess(Context c, String pkgName) {
        if (Prefs.isWhitelisted(c, pkgName)) return null;
        try {
            PackageInfo pi = c.getPackageManager().getPackageInfo(pkgName, PKG_FLAGS);
            return assess(c, pi, System.currentTimeMillis());
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * 安装即深度分析：清单评分 + APK 拆包（DEX/资产/组件）+ 签名基线。
     *
     * <p>只在装包广播（安装/更新）里调用，不进入 30s 全量扫描，避免频繁拆包。
     * 开关由 {@link Prefs#isDeepInstallScan(Context)} 控制，关闭时调用方应回退到
     * {@link #assess(Context, String)}。</p>
     */
    public static AppRisk assessDeep(Context c, String pkgName) {
        if (c == null || pkgName == null || pkgName.isEmpty()) return null;
        if (Prefs.isWhitelisted(c, pkgName)) return null;
        PackageManager pm = c.getPackageManager();
        PackageInfo pi;
        try {
            int flags = PKG_FLAGS;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                flags |= PackageManager.GET_SIGNING_CERTIFICATES;
            } else {
                flags |= PackageManager.GET_SIGNATURES;
            }
            pi = pm.getPackageInfo(pkgName, flags);
        } catch (Exception e) {
            return null;
        }

        long now = System.currentTimeMillis();
        AppRisk base = assess(c, pi, now);
        if (pi.applicationInfo == null) return base;

        boolean system = (pi.applicationInfo.flags
                & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0;
        SignatureBaseline.Result sig = SignatureBaseline.Result.NONE;
        ApkAnalyzer.Report report = null;
        if (!system) {
            sig = SignatureBaseline.check(c, pi);
            try {
                String source = pi.applicationInfo.sourceDir;
                File apk = source == null ? null : new File(source);
                if (apk != null && apk.isFile() && apk.length() > 0
                        && apk.length() <= 100L * 1024 * 1024) {
                    report = ApkAnalyzer.analyze(c, apk);
                }
            } catch (Throwable ignored) {
            }
        }

        List<String> reasons = new ArrayList<>();
        if (base != null && base.reasons != null) reasons.addAll(base.reasons);
        int score = base == null ? 0 : base.score;
        boolean confirmed = base != null && base.confirmed;
        String signature = base == null ? null : base.signature;
        boolean blacklisted = base != null && base.blacklisted;
        boolean hidden = base != null ? base.hidden
                : pm.getLaunchIntentForPackage(pkgName) == null;
        boolean homeDefault = base != null ? base.homeDefault : isHomeDefault(c, pkgName);
        boolean launcherAbuse = base != null && base.launcherAbuse;
        int granted = base == null ? 0 : base.granted;
        boolean deep = false;

        // 签名基线变化：重打包/被替换，直接确诊
        if (sig.changed) {
            deep = true;
            confirmed = true;
            score = SCORE_SIGNATURE;
            reasons.add(0, "签名基线变化：" + SignatureBaseline.shortHash(sig.oldSigner)
                    + " → " + SignatureBaseline.shortHash(sig.newSigner)
                    + "（应用被重打包/替换）");
        }

        // APK 拆包结果并入评分
        if (report != null) {
            if (report.score >= 60 || report.hits.size() >= 3) {
                deep = true;
                confirmed = true;
                score = SCORE_SIGNATURE;
                reasons.add("安装包深度分析确诊：评分 " + report.score
                        + "，命中 " + report.hits.size() + " 项 DEX 特征");
            } else if (report.score >= 30 || !report.hits.isEmpty()) {
                deep = true;
                score += 3;
                reasons.add("安装包深度分析：评分 " + report.score
                        + (report.hits.isEmpty() ? "" : "，" + report.hits.get(0)));
            }
            if (report.luaAssets > 0) {
                deep = true;
                score += 2;
                reasons.add("assets 含 " + report.luaAssets
                        + " 个 Lua 脚本（AndroLua 锁机生成器形态）");
            }
            for (int i = 0; i < report.components.size() && i < 2; i++) {
                reasons.add(report.components.get(i));
            }
        }

        if (!deep && base == null) return null;

        String label;
        if (base != null) {
            label = base.label;
        } else {
            try {
                label = pm.getApplicationLabel(pi.applicationInfo).toString();
            } catch (Exception e) {
                label = pkgName;
            }
        }
        boolean risk = confirmed || blacklisted || score >= riskThreshold(c);
        return new AppRisk(label, pkgName, granted, score, risk, dedupe(reasons),
                signature, homeDefault, confirmed, hidden, blacklisted, launcherAbuse);
    }

    private static List<String> dedupe(List<String> in) {
        List<String> out = new ArrayList<>();
        for (String s : in) {
            if (s != null && !s.isEmpty() && !out.contains(s)) out.add(s);
        }
        return out;
    }

    /**
     * 灰名单：评分在 (0, 风险阈值) 之间、不足以自动处置但仍可疑的应用。
     * OCR 监控（锁机病毒防护）命中时冻结这批应用。
     */
    public static List<AppRisk> borderlineApps(Context c) {
        List<AppRisk> out = new ArrayList<>();
        for (AppRisk a : scan(c)) {
            if (!a.risk) out.add(a);
        }
        return out;
    }

    /** 当前模式的风险判定阈值：日常 7（低误报），严格 4（灵敏）。 */
    public static int riskThreshold(Context c) {
        return Prefs.isStrict(c) ? STRICT_RISK_THRESHOLD : DAILY_RISK_THRESHOLD;
    }

    /**
     * 高危盯梢分层：无桌面图标 / 设备管理员 / ADB 侧载 / 签名确诊的应用。
     * 真 OCR 路径（录屏）的前台闸门用——前台是这类应用时才处理识别结果，
     * 避免观看锁机病毒讲解视频时画面里的话术触发误冻结。
     */
    public static boolean isWatchTier(AppRisk a) {
        if (a.blacklisted) return true;
        if (a.signature != null) return true;
        for (String r : a.reasons) {
            if (r.equals("无桌面图标") || r.equals("设备管理员")
                    || r.equals("经ADB/shell侧载且无图标")) return true;
        }
        return false;
    }

    /** 是否允许被 OCR 监控冻结：非本应用、非 Dhizuku、非系统应用、非白名单。 */
    public static boolean isFreezeCandidate(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        if (pkg.equals(c.getPackageName())) return false;
        if ("com.rosan.dhizuku".equals(pkg)) return false;
        if (Prefs.isWhitelisted(c, pkg)) return false;
        try {
            ApplicationInfo ai = c.getPackageManager().getApplicationInfo(pkg, 0);
            return (ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static AppRisk assess(Context c, PackageInfo pi, long now) {
        PackageManager pm = c.getPackageManager();
        // 自身绝不纳入评估：疾风自己声明了无障碍服务与悬浮窗，又带 .shizuku Provider，
        // 会被本评分模型判成"Shizuku＋悬浮窗＋无障碍"确诊木马 → 处置流水线会摘掉
        // 疾风自己的无障碍与 Shizuku 授权（用户反馈的"把自己的权限断了"）。
        if (pi.packageName.equals(c.getPackageName())) return null;
        if (pi.requestedPermissions == null) return null;

        // 系统分区应用（OEM 预装/系统签名，含更新后的系统应用）不纳入监控：
        // 无法经普通投放渠道进入系统分区，且华为桌面等系统桌面的无障碍服务属预期能力，
        // 纳入评分只会制造大量误报。
        ApplicationInfo appInfo = pi.applicationInfo;
        if (appInfo != null && (appInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0) return null;

        boolean hasAccessibility = false;
        boolean hasDeviceAdmin = false;
        boolean hasOverlay = false;
        boolean hasBoot = false;
        boolean hasBattery = false;
        boolean reqFgsCamera = false;
        boolean reqFgsMic = false;
        boolean reqCamera = false;
        boolean reqMic = false;
        boolean reqStorage = false;
        boolean reqInstallPkgs = false;
        boolean hasShizuku = false;
        int granted = 0;
        boolean dataAccess = false;

        for (String p : pi.requestedPermissions) {
            if (PERM_ACCESSIBILITY.equals(p)) hasAccessibility = true;
            if (PERM_DEVICE_ADMIN.equals(p)) hasDeviceAdmin = true;
            if (PERM_OVERLAY.equals(p)) hasOverlay = true;
            if (PERM_BOOT.equals(p)) hasBoot = true;
            if (PERM_BATTERY.equals(p)) hasBattery = true;
            if (PERM_FGS_CAMERA.equals(p)) reqFgsCamera = true;
            if (PERM_FGS_MIC.equals(p)) reqFgsMic = true;
            if (PERM_CAMERA.equals(p)) reqCamera = true;
            if (PERM_MIC.equals(p)) reqMic = true;
            if ("android.permission.REQUEST_INSTALL_PACKAGES".equals(p)) reqInstallPkgs = true;
            if ("moe.shizuku.manager.permission.API_V23".equals(p)
                    || "moe.shizuku.manager.permission.API".equals(p)) hasShizuku = true;
            if (PERM_MANAGE_STORAGE.equals(p)
                    || "android.permission.READ_EXTERNAL_STORAGE".equals(p)
                    || "android.permission.WRITE_EXTERNAL_STORAGE".equals(p)) reqStorage = true;

            if (pm.checkPermission(p, pi.packageName) == PackageManager.PERMISSION_GRANTED) {
                if (isDangerous(p)) granted++;
                if (DATA_PERMS.contains(p)) dataAccess = true;
            }
        }

        // 无障碍服务的绑定权限常只挂在 <service android:permission> 上而漏写
        // <uses-permission>（真实样本 DY免费直装 即如此），uses-permission 扫不到，
        // 必须再扫一遍 service 声明，否则无障碍滥用直接漏评 3 分
        if (!hasAccessibility && pi.services != null) {
            for (android.content.pm.ServiceInfo si : pi.services) {
                if (PERM_ACCESSIBILITY.equals(si.permission)) {
                    hasAccessibility = true;
                    break;
                }
            }
        }

        // Shizuku 能力也可能只体现为 Provider（包名 + ".shizuku"），权限声明的变种一并识别
        if (!hasShizuku && pi.providers != null) {
            for (android.content.pm.ProviderInfo p : pi.providers) {
                if (p.authority != null && p.authority.endsWith(".shizuku")) {
                    hasShizuku = true;
                    break;
                }
            }
        }

        boolean noLauncher = pm.getLaunchIntentForPackage(pi.packageName) == null;
        boolean recent = pi.firstInstallTime > now - RECENT_WINDOW_MS;

        // 桌面类应用（抽屉可见 + 注册 HOME）：无障碍/悬浮窗对这类应用是预期能力
        // （手势操作、通知徽章、浮动面板），不计滥用加分。
        // 只声明 HOME 而无 LAUNCHER 入口的"假桌面"不享受豁免（noLauncher 为 true，
        // 全部组合启发式与满分无障碍权重照常生效）。
        boolean launcherClass = !noLauncher && isHomeApp(pm, pi.packageName);
        boolean homeDefault = isDefaultHome(pm, pi.packageName);

        // 母体注入链特征：投放来源 + 桥接端点
        boolean shellInstalled = isShellInstalled(pm, pi.packageName);
        boolean hasProvider = pi.providers != null && pi.providers.length > 0;

        // —— 第一层：签名库确诊（真实样本特征，优先级最高） ——
        String signature = SignatureDB.match(c, pi, noLauncher, hasDeviceAdmin);

        // —— 第二层：滥用行为 + 组合启发式加权融合 ——
        int score = 0;
        List<String> reasons = new ArrayList<>();
        if (hasAccessibility) {
            if (launcherClass) {
                // 桌面类应用的无障碍服务用于手势/自动整理等，是商店上架的常规能力
                reasons.add("无障碍服务（桌面类应用，预期能力不计分）");
            } else {
                score += SCORE_ACCESSIBILITY;
                reasons.add("无障碍服务");
            }
        }
        if (hasDeviceAdmin) {
            score += SCORE_DEVICE_ADMIN;
            reasons.add("设备管理员");
        }
        if (hasOverlay) {
            if (launcherClass) {
                reasons.add("悬浮窗（桌面类应用，预期能力不计分）");
            } else {
                score += SCORE_OVERLAY;
                reasons.add("悬浮窗");
            }
        }
        if (noLauncher) {
            score += SCORE_NO_LAUNCHER;
            reasons.add("无桌面图标");
        }
        if (recent) {
            score += SCORE_RECENT;
            reasons.add("近期安装");
        }
        if (hasAccessibility && dataAccess) {
            score += SCORE_DATA_ACCESS;
            reasons.add("可触达短信/通讯录/账号");
        }
        if (granted >= PERM_SPAM_LIMIT) {
            score += SCORE_PERM_SPAM;
            reasons.add("危险权限 " + granted + " 项");
        }
        // 以下组合启发式均以"无桌面图标"为前置门（System Service 样本的本质特征），
        // 有桌面入口的普通应用（相机、查找设备、通讯工具等）不会因此加分，控制误杀。
        // 窃密组合：摄像头+麦克风+存储（样本核心间谍能力）
        if (noLauncher && reqCamera && reqMic && reqStorage) {
            score += SCORE_SPY_COMBO;
            reasons.add("摄像头+麦克风+存储窃密组合");
        }
        // 隐秘摄像头/麦克风前台服务类型（API 34 标记）
        if (noLauncher && (reqFgsCamera || reqFgsMic)) {
            score += SCORE_SILENT_FGS;
            reasons.add(reqFgsCamera ? "摄像头前台服务" : "麦克风前台服务");
        }
        // 无图标 + 开机自启持久化（样本母体驱动链）
        if (noLauncher && hasBoot) {
            score += SCORE_HIDDEN_PERSIST;
            reasons.add("无图标且开机自启");
        }
        // 电池白名单（保活）
        if (noLauncher && hasBattery && hasBoot) {
            score += SCORE_BATTERY_WHITELIST;
            reasons.add("申请电池白名单");
        }
        // 母体投放：ADB/shell 侧载且隐藏（pm install 由 shell 执行，安装来源残留 com.android.shell）
        if (noLauncher && shellInstalled) {
            score += SCORE_SHELL_SIDELOAD;
            reasons.add("经ADB/shell侧载且无图标");
        }
        // 母体驱动端点：无图标 + 暴露 ContentProvider + 申请摄像头/麦克风（样本 .bridge 桥的泛化）
        if (noLauncher && hasProvider && (reqCamera || reqMic)) {
            score += SCORE_HIDDEN_BRIDGE;
            reasons.add("隐藏桥接Provider端点");
        }
        // Lua 生成器框架（DY免费直装 锁机样本的载体，大量"一键锁机/直装"生成器都基于
        // AndroLua，恶意逻辑藏在加密 Lua 资产里静态不可见）。框架本身是正当工具，
        // 单独出现不计分；一旦与悬浮窗/静默安装组合（锁机弹窗与诱导安装的前提）才加分。
        if (isLuaFramework(pi) && (hasOverlay || reqInstallPkgs)) {
            score += SCORE_LUA_FRAMEWORK;
            reasons.add("Lua生成器框架＋悬浮窗/静默安装（锁机生成器常用组合）");
        }
        // Shizuku shell 执行能力：单独存在是正常工具（雹/App Ops 类），但与悬浮窗或
        // 无障碍组合时就是"能锁屏、能自杀重拉、普通杀进程无效"的锁机形态。
        if (hasShizuku && (hasOverlay || hasAccessibility)) {
            score += SCORE_SHIZUKU;
            reasons.add("Shizuku shell 执行能力＋悬浮窗/无障碍组合");
        }

        // 第三代锁机主形态（有图标版）：DY直装 类生成器产物自带 LAUNCHER 图标，
        // 静态分 3(无障碍)+2(管理员)+1(悬浮窗)=6 分，差 1 分够不上日常阈值 7。
        // 日常模式刻意不动手（维持"有图标高风险只记录"的低误报策略，企业 MDM/家长
        // 控制等灰色应用不被误杀）；严格模式（用户主动选择灵敏）追加 +4 越过阈值 4，
        // 触发自动强处置。默认桌面不享受任何加成。
        boolean launcherAbuse = !homeDefault && !noLauncher && hasAccessibility
                && hasDeviceAdmin && hasOverlay;
        if (launcherAbuse && Prefs.isStrict(c)) {
            score += SCORE_LAUNCHER_ABUSE;
            reasons.add("带图标锁机主形态：设备管理员＋悬浮窗＋无障碍（第三代勒索常见组合）");
        }

        // —— 第三层：无签名确诊组合（规则式判定）。评分是给"可疑程度"打分的软机制，
        // 组合规则是硬规则：以下每一条的特征组合在正当应用里都不存在，命中即确诊，
        // 与模式无关立即强处置（签名确诊之外的补充，签名库仍然保留且优先）。
        // 默认桌面豁免：即使命中也不确诊自动杀（强杀默认桌面会导致系统无桌面可用）。
        String killCombo = null;
        if (!homeDefault) {
            if (noLauncher && hasDeviceAdmin && hasOverlay) {
                killCombo = "勒索铁三角：无图标+设备管理员+悬浮窗（防卸载+覆盖锁屏）";
            } else if (noLauncher && reqCamera && reqMic && reqStorage) {
                killCombo = "间谍窃密：无图标+摄像头+麦克风+存储";
            } else if (noLauncher && shellInstalled && (reqFgsCamera || reqFgsMic || hasProvider)) {
                killCombo = "母体投放：ADB侧载+无图标+隐秘服务/桥端点";
            } else if (noLauncher && hasProvider && (reqCamera || reqMic)) {
                killCombo = "驱动端点：无图标+桥接Provider+摄像头/麦克风";
            } else if (noLauncher && hasDeviceAdmin && (reqCamera || reqMic)) {
                killCombo = "无图标管理员+摄像头/麦克风（远程间谍/防卸载）";
            } else if (noLauncher && reqInstallPkgs && hasOverlay) {
                killCombo = "无图标+静默安装+悬浮窗（诱导安装/锁机生成器）";
            } else if (isLuaFramework(pi) && hasOverlay && reqInstallPkgs) {
                killCombo = "Lua锁机生成器：AndroLua+悬浮窗+静默安装";
            } else if (hasShizuku && hasOverlay && hasAccessibility) {
                killCombo = "Shizuku shell＋悬浮窗＋无障碍（可直接锁屏且普通杀进程无效）";
            }
        }
        boolean confirmed = signature != null || killCombo != null;
        if (killCombo != null) {
            reasons.add("确诊组合：" + killCombo);
            if (score < SCORE_HEURISTIC_CONFIRM) score = SCORE_HEURISTIC_CONFIRM;
        }

        // —— 第四层：多步主防行为链（与启发式双向联动） ——
        // 链上加成直接并入总分：静态分低但链上坐实（如 O泡果奶 静态 0 分 +
        // "悬浮窗→音量强拉"链 +6）也能越过阈值；反向联动：静态分已达严格
        // 阈值时链信号与之相互印证，再 +1。
        int staticScore = score;
        int chainBonus = BehaviorChain.chainBonus(pi.packageName, reasons);
        if (chainBonus > 0) {
            score += chainBonus;
            if (staticScore >= STRICT_RISK_THRESHOLD) {
                score += 1;
                reasons.add("行为链与静态特征相互印证");
            }
        }

        // 用户黑名单：本人亲自拉黑 = 确认威胁，无视评分与模式直接判高风险自动拦截。
        // 白名单在入口处（scan/assess 首行）已整体放行，优先级高于黑名单。
        boolean blacklisted = Prefs.isBlacklisted(c, pi.packageName);

        // 无签名、无特征 → 不进入结果；黑名单应用例外（本身就是要拦的目标）
        if (signature == null && score == 0 && !blacklisted) return null;

        boolean risk = confirmed || blacklisted || score >= riskThreshold(c);
        if (blacklisted) reasons.add(0, "用户黑名单");
        if (signature != null) score = SCORE_SIGNATURE;

        String label = pm.getApplicationLabel(pi.applicationInfo).toString();
        return new AppRisk(label, pi.packageName, granted, score, risk, reasons,
                signature, homeDefault, confirmed, noLauncher, blacklisted, launcherAbuse);
    }

    /** 该包是否当前默认桌面（HOME）。供紧急介入面板等处豁免判断。 */
    public static boolean isHomeDefault(Context c, String pkg) {
        return isDefaultHome(c.getPackageManager(), pkg);
    }

    /** 该包是否基于 AndroLua/Lua 生成器框架（application 类或任一组件落在 com.androlua.* 下）。 */
    public static boolean isLuaFramework(PackageInfo pi) {
        try {
            if (pi.applicationInfo != null && pi.applicationInfo.className != null
                    && pi.applicationInfo.className.startsWith("com.androlua.")) {
                return true;
            }
        } catch (Exception ignored) {
        }
        if (pi.activities != null) {
            for (ActivityInfo ai : pi.activities) {
                if (ai.name != null && ai.name.startsWith("com.androlua.")) return true;
            }
        }
        if (pi.services != null) {
            for (android.content.pm.ServiceInfo si : pi.services) {
                if (si.name != null && si.name.startsWith("com.androlua.")) return true;
            }
        }
        return false;
    }

    /** 该包是否注册为桌面（HOME 候选）。 */
    private static boolean isHomeApp(PackageManager pm, String pkg) {
        Intent home = new Intent(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        for (ResolveInfo ri : pm.queryIntentActivities(home, 0)) {
            if (ri.activityInfo != null && pkg.equals(ri.activityInfo.packageName)) return true;
        }
        return false;
    }

    /** 该包是否为当前默认桌面（用户按 Home 键实际进入的桌面）。 */
    private static boolean isDefaultHome(PackageManager pm, String pkg) {
        Intent home = new Intent(Intent.ACTION_MAIN);
        home.addCategory(Intent.CATEGORY_HOME);
        ResolveInfo ri = pm.resolveActivity(home, PackageManager.MATCH_DEFAULT_ONLY);
        return ri != null && ri.activityInfo != null && pkg.equals(ri.activityInfo.packageName);
    }

    public static int cut(Context c, String pkg, String label) {
        AppRisk probe = assess(c, pkg);
        return cut(c, pkg, label, probe != null && probe.confirmed);
    }

    public static int cut(Context c, AppRisk app) {
        return cut(c, app.pkg, app.label, app.confirmed);
    }

    /** 复活探测的等待窗口：给系统时间让进程真正退出，再确认是否被守护进程拉起。 */
    private static final long REVIVE_PROBE_DELAY_MS = 600;

    /**
     * 统一处置流水线——自动拦截（轮询/安装即检）与手动触发（紧急介入面板/黑名单）共用。
     *
     * 处置方式（防护设置可改，默认 Dhizuku 断权 + 冻结）：
     *  - dhizuku_freeze：Dhizuku 断权 + 冻结（可解冻恢复）；
     *  - do_delete：Dhizuku（设备主人）冻结 + 强删；
     *  - shizuku_delete：Shizuku 断权 + 强删；
     *  - shizuku_freeze：Shizuku 断权 + 冻结（pm disable-user）；
     *  - revoke_only：仅吊销权限 + 结束进程（不冻结不删除）。
     * 处置方式对"评分过线但未确诊的可疑应用"与"已确诊应用"统一生效，不再自动降级：
     * 用户选择的处置方式就是最终执行方式（删除不可恢复，请在设置中确认所选方式）。
     *
     * 顺序：⓪ Shizuku 断权强杀 → ① 结束进程 → ② 冻结 → ③ 复活探测 → ⑤ 吊销权限 → 强删。
     *
     * @return 实际吊销的危险权限数；-1 表示无可用处置通道（仅完成结束进程）
     */
    private static int cut(Context c, String pkg, String label, boolean confirmed) {
        // 最后一道自保闸：无论调用方传进来什么，处置流水线绝不作用于自身与能力通道。
        if (pkg == null || pkg.isEmpty()) return 0;
        if (pkg.equals(c.getPackageName())
                || "android".equals(pkg)
                || "moe.shizuku.privileged.api".equals(pkg)
                || "rikka.shizuku".equals(pkg)
                || "com.rosan.dhizuku".equals(pkg)) {
            Prefs.addLog(c, "已阻止处置「" + pkg + "」：该包是防护自身/能力通道，处置会断掉疾风的权限");
            return 0;
        }
        String mode = Prefs.getDisposalMode(c);
        // 处置前通道预检：在任何卸载/冻结/强停之前，先确认目标属性与可用通道。
        PreflightCheck.PreflightResult preflight = PreflightCheck.check(c, pkg);
        Prefs.addLog(c, "处置预检「" + label + "」：" + preflight.describe()
                + "；推荐路径：" + preflight.recommendedPath());
        if (preflight instanceof PreflightCheck.TargetIsDeviceAdminComponent
                && preflight.deviceOwnerAvailable) {
            PreflightCheck.TargetIsDeviceAdminComponent admin =
                    (PreflightCheck.TargetIsDeviceAdminComponent) preflight;
            boolean removed = PreflightCheck.removeActiveAdmin(c, admin.adminComponent);
            Prefs.addLog(c, removed
                    ? "预检：已移除目标设备管理员 " + admin.adminComponent
                    : "预检：移除目标设备管理员失败，将继续尝试其他通道");
        }
        if (!preflight.canProceed()) {
            Prefs.addLog(c, "预检：Device Owner / Shizuku / XManager 均不可用，将仅结束进程");
        }
        // 扩展模式：插件（ADB shell 权限）可用时并行下发一次特权封堵，
        // 挂起/强停/权限拦腰由 shell 侧完成，即使本进程随后被杀也生效
        AxeronBridge.enhanceCut(c, pkg);
        // 处置方式统一生效：评分过线（未确诊）与确诊应用都按用户选择执行，不做自动降级
        boolean doDelete = Prefs.DISPOSAL_DO_DELETE.equals(mode);
        boolean szDelete = Prefs.DISPOSAL_SHIZUKU_DELETE.equals(mode);
        boolean onlyRevoke = Prefs.DISPOSAL_REVOKE_ONLY.equals(mode);
        // 冻结/吊销/强删全部走 Shizuku shell 直跑通道（pm disable-user / pm revoke /
        // pm uninstall），不再依赖 Dhizuku 设备主人——掉授权/绑定超时导致的处置失败随之消失
        boolean shellReady = ShizukuShell.ready();
        Prefs.addLog(c, "处置「" + label + "」通道自检：Shizuku "
                + (shellReady ? "可用（直跑通道）" : "不可用")
                + "，方式：" + Prefs.describeDisposalMode(mode));
        ShizukuShell.healProviders(c);

        // ⓪ Shizuku 强杀（针对「终末神明Plus」类带 Shizuku 权限的病毒）：
        // killBackgroundProcesses 杀不掉前台进程，病毒还会用自己的 shell am start 自我复活。
        // 先吊销其 Shizuku 授权（断 shell 通道），再 am force-stop 整体终止；
        // 内含拆设备管理员与停用无障碍（防卸载链路在冻结/卸载前拆除）。
        ShizukuShell.hardKill(c, pkg);

        // ① 结束进程
        killProcess(c, pkg);

        // 删除类方式（断权 + 强删 / 冻结后强删）：确认威胁直接卸载
        if (szDelete || doDelete) {
            boolean ok = ShizukuShell.uninstall(c, pkg);
            // Dhizuku 设备主人兜底强删（Shizuku 不可用/被系统拒绝时仍能删掉防卸载包）
            if (!ok) ok = DhizukuGuard.uninstallSync(c, pkg);
            if (ok) {
                Prefs.removeFrozenApp(c, pkg);
                Prefs.removePendingDispose(c, pkg);
                Prefs.addLog(c, "处置「" + label + "」：断权 + 强制卸载完成（Shizuku/Dhizuku 通道）");
                return 0;
            }
            boolean frozen = ShizukuShell.disableUser(c, pkg);
            if (frozen) Prefs.addFrozenApps(c, java.util.Collections.singletonList(pkg));
            Prefs.addLog(c, "处置「" + label + "」：强制卸载失败，已降级为冻结"
                    + (shellReady ? "" : "（Shizuku 通道不可用）"));
            return frozen ? 0 : -1;
        }

        if (!shellReady) {
            // 无 Shizuku：结束进程 + 异步复活复核；确诊木马额外拉起本应用夺回屏幕。
            scheduleReviveProbe(c, pkg, confirmed);
            // Dhizuku（设备主人）兜底：隐藏冻结 + 阻断运行时危险权限，均不需要 shell。
            // 这两项是 Dhizuku 已授权时的真实处置能力（此前完全没被用上）。
            int hidden = DhizukuGuard.freezeSync(c, java.util.Collections.singletonList(pkg));
            if (hidden > 0) {
                Prefs.addFrozenApps(c, java.util.Collections.singletonList(pkg));
            }
            int dhizukuRevoked = DhizukuGuard.denyDangerousPermissionsSync(c, pkg);
            boolean handledByDhizuku = hidden > 0 || dhizukuRevoked > 0;
            Prefs.addLog(c, "处置「" + label + "」（" + Prefs.describeDisposalMode(mode) + "）"
                    + "：结束进程 → 已安排复活复核"
                    + (confirmed ? " → 已拉起本应用夺回屏幕" : "")
                    + (hidden > 0 ? " → Dhizuku 设备主人已隐藏冻结" : "")
                    + (dhizukuRevoked > 0 ? " → Dhizuku 阻断 " + dhizukuRevoked + " 项危险权限" : "")
                    + (handledByDhizuku ? "" : " → Shizuku/Dhizuku 均无法冻结或吊销权限，建议立即卸载"));
            Prefs.addPendingDispose(c, pkg);
            return handledByDhizuku ? dhizukuRevoked : -1;
        }

        // ② 冻结（pm disable-user）：包在 pm enable 前无法运行，服务/悬浮窗/钓鱼页整体失活。
        //    记入冻结名单——任何处置都可经主界面一键解冻恢复，处置永远可逆。
        boolean frozen = false;
        if (!onlyRevoke) {
            frozen = ShizukuShell.disableUser(c, pkg);
            if (frozen) Prefs.addFrozenApps(c, java.util.Collections.singletonList(pkg));
        }

        // ③④ 异步复活复核：不阻塞处置主流程，600ms 后检查是否被重新拉起并补杀
        scheduleReviveProbe(c, pkg, false);

        // ⑤ 吊销全部危险权限（合并成一条 shell 命令：原本 10 次独立 fork 降为 1 次，
        //    处置动作与力度完全不变，只是不再为每个权限单独起一个 shell）
        int count = 0;
        StringBuilder revokeAll = new StringBuilder();
        for (String perm : DANGEROUS) {
            revokeAll.append("pm revoke ").append(pkg).append(' ').append(perm).append("; ");
        }
        String revokeOut = ShizukuShell.exec(c, revokeAll.toString());
        if (revokeOut != null) {
            // 按行精确匹配：pm revoke 成功时只输出一行 Success，
            // 不能用 indexOf 统计（异常堆栈/回显里出现同名字样会虚高）
            for (String line : revokeOut.split("\n")) {
                if ("Success".equals(line.trim())) count++;
            }
        }

        // ⑥ 特殊权限处置（pm revoke 对它们无效）：appops 拒绝悬浮窗 / 通知 / 后台 /
        //    前台服务 / 唤醒锁，并把该包从无障碍服务列表里移除
        StringBuilder special = new StringBuilder();
        special.append("appops set ").append(pkg).append(" SYSTEM_ALERT_WINDOW deny; ");
        special.append("appops set ").append(pkg).append(" POST_NOTIFICATION deny; ");
        special.append("appops set ").append(pkg).append(" RUN_IN_BACKGROUND deny; ");
        special.append("appops set ").append(pkg).append(" RUN_ANY_IN_BACKGROUND deny; ");
        special.append("appops set ").append(pkg).append(" START_FOREGROUND deny; ");
        special.append("appops set ").append(pkg).append(" WAKE_LOCK deny; ");
        ShizukuShell.exec(c, special.toString());
        try {
            ShizukuShell.disableAccessibility(c, pkg);
        } catch (Throwable ignored) {
        }

        // ⑦ 记入待开机复核清单：重启后复查是否被系统或病毒自身恢复
        Prefs.addPendingDispose(c, pkg);

        Prefs.addLog(c, "处置「" + label + "」（" + Prefs.describeDisposalMode(mode) + "）"
                + "：结束进程 → 冻结" + (onlyRevoke ? "（本模式不冻结）" : (frozen ? "成功" : "失败"))
                + " → 已安排复活复核"
                + " → 吊销 " + count + " 项危险权限");
        return count;
    }

    /** 复活复核线程池：4 路并行，避免多个目标排队把复核拖到十秒级。 */
    private static final java.util.concurrent.ScheduledExecutorService REVIVE_POOL =
            java.util.concurrent.Executors.newScheduledThreadPool(4,
                    new java.util.concurrent.ThreadFactory() {
                        private int seq = 0;

                        @Override
                        public Thread newThread(Runnable r) {
                            Thread t = new Thread(r, "revive-probe-" + (++seq));
                            t.setDaemon(true);
                            return t;
                        }
                    });

    /** 异步复活复核：600ms 后检查进程是否被重新拉起，复活则再杀一次，不阻塞处置流水线。 */
    private static void scheduleReviveProbe(final Context c, final String pkg, final boolean kick) {
        try {
            REVIVE_POOL.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        boolean revived = probeRevive(c, pkg);
                        if (revived) {
                            BehaviorChain.record(c, pkg, BehaviorChain.EVT_REVIVE);
                            Prefs.addLog(c, "复活复核：「" + pkg + "」被重新拉起，已再次终止");
                        }
                        if (kick) kickLockScreen(c, pkg);
                    } catch (Throwable ignored) {
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    /**
     * 无 Dhizuku 时的锁机兜底：确诊木马挡住屏幕且无法冻结/吊销权限时，
     * 依次尝试把本应用的告警页/紧急介入面板拉到前台，替用户夺回操作能力。
     * 失败（后台启动限制）时静默返回，不阻断处置流水线。
     */
    private static void kickLockScreen(Context c, String pkg) {
        try {
            Intent i = new Intent(c, EmergencyActivity.class);
            EmergencyActivity.launch(c, i, false);
        } catch (Exception ignored) {
            // Android 10+ 后台启动 Activity 限制：失败时仅记录，不抛异常
        }
    }

    /** ③④ 复活探测：等待一个探测窗口后确认进程是否仍在；在则再结束一次并返回 true。 */
    private static boolean probeRevive(Context c, String pkg) {
        sleepQuietly(REVIVE_PROBE_DELAY_MS);
        if (isProcessAlive(c, pkg)) {
            killProcess(c, pkg);
            sleepQuietly(REVIVE_PROBE_DELAY_MS);
            return true;
        }
        return false;
    }

    private static void sleepQuietly(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * 进程是否仍在运行（尽最大努力）。Android O+ 起 getRunningAppProcesses 默认只返回
     * 本应用进程，取不到他包进程时返回 false——冻结成功时该包本就被系统禁止运行，
     * 返回 false 即正确结论；仅在冻结失败时才可能漏报复活。注意本方法会阻塞调用线程。
     */
    private static boolean isProcessAlive(Context c, String pkg) {
        // Shizuku 通道的 pidof 是准确的他包存活判断（Android O+ 普通应用查不到他包进程）。
        // 复活探测的准确性直接决定"冻结失败时能否补刀"，有 shell 通道就优先用它。
        if (ShizukuShell.ready()) {
            return ShizukuShell.isProcessAlive(c, pkg);
        }
        try {
            ActivityManager am = (ActivityManager) c.getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) return false;
            List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
            if (procs == null) return false;
            for (ActivityManager.RunningAppProcessInfo p : procs) {
                if (pkg.equals(p.processName)) return true;
                if (p.pkgList != null) {
                    for (String pp : p.pkgList) {
                        if (pkg.equals(pp)) return true;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /**
     * 升级处置：插件上报「同一应用被拦截后仍反复自启达到阈值」时强制卸载。
     *
     * <p>不依赖用户选择的处置模式：能删就删；删不掉则冻结并循环强停，
     * 保证应用至少无法继续运行。自身/系统应用/白名单/能力通道一律拒绝。</p>
     */
    public static int forceRemove(Context c, String pkg, String label) {
        if (c == null || pkg == null || pkg.isEmpty()) return -1;
        if (pkg.equals(c.getPackageName())
                || "android".equals(pkg)
                || "moe.shizuku.privileged.api".equals(pkg)
                || "rikka.shizuku".equals(pkg)
                || "com.rosan.dhizuku".equals(pkg)
                || SystemAppGuard.isProtected(pkg)
                || Prefs.isWhitelisted(c, pkg)) {
            Prefs.addLog(c, "已阻止升级处置「" + pkg + "」：系统应用/白名单/能力通道");
            return -1;
        }
        String name = label == null || label.isEmpty() ? pkg : label;
        ShizukuShell.hardKill(c, pkg);
        killProcess(c, pkg);

        boolean ok = ShizukuShell.uninstall(c, pkg);
        if (!ok) ok = DhizukuGuard.uninstallSync(c, pkg);
        if (ok) {
            Prefs.removeFrozenApp(c, pkg);
            Prefs.removePendingDispose(c, pkg);
            Prefs.clearPluginIntercept(c, pkg);
            Prefs.addLog(c, "【升级处置】「" + name + "」达到 "
                    + Prefs.QUARANTINE_THRESHOLD + " 次拦截仍自启，已强制卸载");
            AlertHelper.show(c, "疾风反病毒 · 已强制卸载",
                    "「" + name + "」多次拦截后仍反复自启，已按升级策略强制卸载。", pkg);
            return 1;
        }

        boolean frozen = ShizukuShell.disableUser(c, pkg);
        if (frozen) Prefs.addFrozenApps(c, java.util.Collections.singletonList(pkg));
        for (int i = 0; i < 3; i++) {
            ShizukuShell.exec(c, "am force-stop --user 0 " + pkg);
            try {
                Thread.sleep(800);
            } catch (InterruptedException ignored) {
            }
        }
        Prefs.addLog(c, "【升级处置】「" + name + "」强制卸载失败，已"
                + (frozen ? "冻结并循环强停" : "尝试循环强停（冻结失败）")
                + "，请手动卸载");
        AlertHelper.show(c, "疾风反病毒 · 升级处置未完成",
                "「" + name + "」强制卸载失败，已冻结并循环强停。请到系统设置手动卸载。", pkg);
        return frozen ? 0 : -1;
    }

    public static void killProcess(Context c, String pkg) {
        try {
            ActivityManager am = (ActivityManager) c.getSystemService(Context.ACTIVITY_SERVICE);
            if (am != null) am.killBackgroundProcesses(pkg);
        } catch (Exception ignored) {
            // 处置流水线第一步，失败不应中断后续冻结/吊销
        }
    }

    /**
     * 强制卸载（严格模式的覆盖者处置）：Shizuku 断权 + pm uninstall。
     * 防卸载链路已在 hardKill 内拆除（shell 侧 dpm remove-active-admin）。
     * 用于"确认性足够"的场景（如严格模式下实时覆盖防护层的应用），不经过处置方式设置。
     */
    public static void forceUninstall(Context c, String pkg, String label) {
        if (!isFreezeCandidate(c, pkg)) return;
        ShizukuShell.hardKill(c, pkg);
        killProcess(c, pkg);
        if (ShizukuShell.uninstall(c, pkg) || DhizukuGuard.uninstallSync(c, pkg)) {
            Prefs.removeFrozenApp(c, pkg);
            Prefs.addLog(c, "强制卸载「" + label + "」：Shizuku/Dhizuku 通道完成");
            return;
        }
        Prefs.addLog(c, "强制卸载「" + label + "」失败：Shizuku/Dhizuku 通道不可用或被系统拒绝，请手动卸载");
    }

    /** 该包是否由 ADB/shell 安装（母体经 pm install 投放子病毒的残留痕迹）。 */
    @SuppressWarnings("deprecation")
    private static boolean isShellInstalled(PackageManager pm, String pkg) {
        try {
            String installer;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                installer = pm.getInstallSourceInfo(pkg).getInstallingPackageName();
            } else {
                installer = pm.getInstallerPackageName(pkg);
            }
            return INSTALLER_SHELL.equals(installer);
        } catch (Exception e) {
            return false;
        }
    }

    /** USB/无线调试是否开启 —— 母体经 ADB shell 注入的前提条件，确诊木马时用于弹窗警示。 */
    public static boolean isAdbEnabled(Context c) {
        try {
            if (Settings.Global.getInt(c.getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1) {
                return true;
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
                    && Settings.Global.getInt(c.getContentResolver(), "adb_wifi_enabled", 0) == 1) {
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static boolean isDangerous(String perm) {
        for (String d : DANGEROUS) if (d.equals(perm)) return true;
        return false;
    }

    private static String join(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (String s : items) sb.append(s).append(" ＋ ");
        sb.setLength(sb.length() - 3);
        return sb.toString();
    }
}
