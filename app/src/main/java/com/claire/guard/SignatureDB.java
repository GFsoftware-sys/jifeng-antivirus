package com.claire.guard;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * 静态签名库。特征来自对真实样本的拆包分析（AndroidManifest + classes.dex，androguard 反编译）：
 *
 * 1. System_Service_1.0.apk（"System Service" 钓鱼桥，子病毒）：
 *  包名        com.servers.ozzbzk
 *  组件        BridgeService / BridgeProvider / BridgeDeviceAdmin / BootReceiver /
 *              PhishActivity / BlackScreenActivity / CameraProxyActivity
 *  Provider    content authority = 包名 + ".bridge"，向外暴露 camera_capture、audio_start、
 *              phish_launch、overlay_show、blackscreen_show 等 20 个命令，仅允许
 *              root/system/shell(uid 0/1000/2000) 调用 —— 即由"母体"经 ADB/shell 驱动
 *  母体配合    无桌面图标 + 设备管理员(BridgeAdmin) + 开机自启 + 空通知前台服务
 *
 * 2. DY免费直装.apk（AndroLua 锁机生成器家族）：
 *  包名        com.cange.mnern.jajza（"com.cange." 为该生成器产物的包名前缀）
 *  本体        com.androlua.Welcome(LAUNCHER) + LuaService + LuaAccessibilityService，
 *              application 类 com.androlua.LuaApplication，android:persistent="true"
 *  载荷        assets 下全部 Lua 脚本为密文（main.lua/main2.lua/layout.lua…），
 *              勒索话术在 mi*.txt / xi*.txt 中以自定义 $NNN$ 数字编码存放 —— 静态拿不到明文，
 *              因此包名前缀是最可靠的特征；启发式侧配合 Lua 框架组合评分兜底变种
 *  权限        SYSTEM_ALERT_WINDOW + REQUEST_INSTALL_PACKAGES，无设备管理员
 *
 * 3. O泡果奶.apk（音频骚扰锁机家族）：
 *  包名        com.opgn.app（"com.opgn." 前缀）
 *  本体        单 MainActivity，循环播放 assets/music.mp3 并每 500ms 把媒体音量
 *              钉回最大值（MusicService 类存在但未在 Manifest 注册，死代码）
 *  权限        仅 MODIFY_AUDIO_SETTINGS —— 无任何可评分的滥用权限，
 *              屏幕上无锁机文字，OCR/无障碍链路原理上不可能命中，只能靠包名签名 + 运行时
 *              音量钉死行为监测（AudioHarassWatcher）覆盖
 *
 * 匹配策略（两层，后者是前者的泛化，用于抵抗 repack 换名）：
 *  L1 精确特征：家族包名前缀 / 样本恶意组件简单名 / ".bridge" authority / 伪装标签
 *     —— 零误报，但 repack 换包名换类名后即失效；
 *  L2 结构泛化特征：不依赖任何具体名字，只看"权限 × 组件 × 安装来源"的拓扑结构。
 *     特征组合在正当应用里不存在（见各规则的 FP 分析），命中即确诊，
 *     对第三代锁机（repack 后仍保留无障碍/管理员/悬浮窗/静默安装的能力组合）有效。
 *
 * 全部特征只使用运行时可读的信息（包名、组件类名、provider authority、应用标签、安装来源），
 * 无需读取其他应用的 dex。
 */
public final class SignatureDB {

    /** 确诊家族名。命中即判为木马，不再依赖启发式评分阈值。 */
    public static final String FAMILY_PHISH_BRIDGE = "钓鱼桥（子病毒）";
    public static final String FAMILY_LUA_LOCKER = "AndroLua 锁机生成器家族（DY直装）";
    public static final String FAMILY_AUDIO_HARASS = "音频骚扰锁机家族（O泡果奶）";
    /** 结构泛化特征命中的家族名（不绑定具体样本）。 */
    public static final String FAMILY_GENERIC_LOCKER = "第三代锁机（结构特征确诊）";

    /** 家族包名前缀 → 家族名。前缀命中即确诊（生成器产物的包名前缀不可用户自定义）。 */
    private static final String[][] PKG_PREFIXES = {
            {"com.servers.ozzbzk", FAMILY_PHISH_BRIDGE},
            {"com.cange.", FAMILY_LUA_LOCKER},
            {"com.opgn.", FAMILY_AUDIO_HARASS},
    };

    /** 样本中的恶意组件类名（简单名）。均为强特征。 */
    private static final Set<String> STRONG_COMPONENTS = new HashSet<>(Arrays.asList(
            "BridgeProvider",
            "BridgeDeviceAdmin",
            "BridgeService",
            "PhishActivity",
            "BlackScreenActivity",
            "CameraProxyActivity"
    ));

    /** 样本 provider authority 的固定后缀（包名 + ".bridge"）。 */
    private static final String AUTHORITY_SUFFIX = ".bridge";

    /** 样本应用标签。单独出现不算，需配合隐藏特征。 */
    private static final String LABEL = "System Service";

    private SignatureDB() {
    }

    /**
     * 对单个已安装应用做签名匹配。
     *
     * @param pi          需带 GET_ACTIVITIES/SERVICES/RECEIVERS/PROVIDERS 标志
     * @param noLauncher  是否无桌面入口
     * @param hasAdmin    是否声明设备管理员
     * @return 命中返回 "家族名 ｜ 证据"，否则 null
     */
    public static String match(Context c, PackageInfo pi, boolean noLauncher, boolean hasAdmin) {
        String pkg = pi.packageName;
        StringBuilder evidence = new StringBuilder();

        // —— L1：精确特征（repack 前零误报）——
        for (String[] f : PKG_PREFIXES) {
            if (pkg.startsWith(f[0])) {
                evidence.append("包名 ").append(pkg);
                return f[1] + " ｜ " + evidence;
            }
        }

        String label = null;
        try {
            if (pi.applicationInfo != null) {
                label = pi.applicationInfo.loadLabel(c.getPackageManager()).toString();
            }
        } catch (Exception ignored) {
        }

        boolean strongComponent = false;
        String componentName = null;
        if (pi.activities != null) {
            for (android.content.pm.ActivityInfo ai : pi.activities) {
                if (isStrong(ai.name)) {
                    strongComponent = true;
                    componentName = ai.name;
                }
            }
        }
        if (pi.services != null) {
            for (android.content.pm.ServiceInfo si : pi.services) {
                if (isStrong(si.name)) {
                    strongComponent = true;
                    componentName = si.name;
                }
            }
        }
        if (pi.receivers != null) {
            for (android.content.pm.ActivityInfo ri : pi.receivers) {
                if (isStrong(ri.name)) {
                    strongComponent = true;
                    componentName = ri.name;
                }
            }
        }

        boolean bridgeAuthority = false;
        if (pi.providers != null) {
            for (ProviderInfo provider : pi.providers) {
                if (provider.authority != null && provider.authority.endsWith(AUTHORITY_SUFFIX)) {
                    bridgeAuthority = true;
                    componentName = componentName == null ? provider.name : componentName;
                }
            }
        }

        // 隐藏应用（无图标）+ 恶意组件名 / 桥 authority / 伪装标签 → 确诊
        if (strongComponent && noLauncher) {
            evidence.append("隐藏应用持有恶意组件 ").append(shortName(componentName));
            return family(evidence);
        }
        if (strongComponent && hasAdmin) {
            evidence.append("设备管理员应用持有恶意组件 ").append(shortName(componentName));
            return family(evidence);
        }
        if (bridgeAuthority && noLauncher) {
            evidence.append("隐藏应用暴露 ").append(AUTHORITY_SUFFIX).append(" 桥 Provider");
            return family(evidence);
        }
        if (LABEL.equals(label) && noLauncher && hasAdmin) {
            evidence.append("伪装标签 \"").append(LABEL).append("\" 的隐藏管理员应用");
            return family(evidence);
        }

        // —— L2：结构泛化特征（不依赖具体名字，抵抗 repack 换名）——
        String generic = matchGeneric(c, pi, noLauncher, hasAdmin);
        if (generic != null) return generic;
        return null;
    }

    /**
     * 结构泛化确诊规则。每条规则的 FP 分析（为什么正当应用不可能命中）：
     *
     *  R1 无障碍 + 设备管理员 + 悬浮窗，无桌面图标
     *     —— 锁机防卸载三件套。正当应用里"隐藏自己 + 拿管理员 + 开无障碍 + 盖悬浮窗"
     *        同时成立不存在（MDM 不隐藏、无障碍工具不拿管理员）。样本 System Service 即此形态。
     *  R2 无障碍 + 悬浮窗 + 静默安装，无桌面图标
     *     —— 母体投放子病毒的形态（无障碍点安装确认 + 悬浮窗诱导）。商店应用不会自己装 APK。
     *  R3 设备管理员 + 静默安装，无桌面图标
     *     —— 远程推送木马的投放端形态。无正当场景。
     *  R4 无障碍 + 悬浮窗 + 摄像头/麦克风，无桌面图标
     *     —— 间谍-锁机混合体（System Service 的 .bridge 摄像头代理泛化）。
     *  R5 设备管理员 + 悬浮窗 + 摄像头/麦克风，无桌面图标
     *     —— 远程间谍 + 防卸载。无正当场景。
     *  R6 无障碍 + 悬浮窗 + 开机自启 + 电池白名单，无桌面图标
     *     —— 持久化保活全家桶。隐藏 + 保活 + 覆盖的组合无正当用途。
     *  R7 ADB/shell 侧载 + 静默安装
     *     —— 母体经 pm install 投放后由子包继续装更多包。正常应用不会装其他应用，
     *        更不会由 shell 安装后又去装应用。
     *  R8 ADB/shell 侧载 + 无障碍 + 悬浮窗
     *     —— shell 注入的即控木马。shell 安装来源 + 滥用能力组合无正当场景。
     *  R9 AndroLua 框架 + 悬浮窗 + 静默安装（有图标也确诊）
     *     —— Lua 锁机生成器（DY直装）的载体形态，与是否隐藏无关。
     *
     * 默认桌面（HOME）在任何模式下都不自动处置，故 R1-R8 全部要求 noLauncher，
     * R9 由 MonitorService 的 homeDefault 豁免兜底。
     */
    private static String matchGeneric(Context c, PackageInfo pi, boolean noLauncher, boolean hasAdmin) {
        if (noLauncher) {
            boolean a11y = hasPermission(pi, "android.permission.BIND_ACCESSIBILITY_SERVICE");
            boolean overlay = hasPermission(pi, "android.permission.SYSTEM_ALERT_WINDOW");
            boolean installPkgs = hasPermission(pi, "android.permission.REQUEST_INSTALL_PACKAGES");
            boolean boot = hasPermission(pi, "android.permission.RECEIVE_BOOT_COMPLETED");
            boolean battery = hasPermission(pi,
                    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS");
            boolean camOrMic = hasPermission(pi, "android.permission.CAMERA")
                    || hasPermission(pi, "android.permission.RECORD_AUDIO");
            boolean shell = isShellInstalled(c, pi);

            if (a11y && hasAdmin && overlay) {
                return hit(FAMILY_GENERIC_LOCKER, "无图标＋无障碍＋设备管理员＋悬浮窗（锁机防卸载三件套）");
            }
            if (a11y && overlay && installPkgs) {
                return hit(FAMILY_GENERIC_LOCKER, "无图标＋无障碍＋悬浮窗＋静默安装（母体投放形态）");
            }
            if (hasAdmin && installPkgs) {
                return hit(FAMILY_GENERIC_LOCKER, "无图标＋设备管理员＋静默安装（远程投放木马）");
            }
            if (a11y && overlay && camOrMic) {
                return hit(FAMILY_GENERIC_LOCKER, "无图标＋无障碍＋悬浮窗＋摄像头/麦克风（间谍锁机混合体）");
            }
            if (hasAdmin && overlay && camOrMic) {
                return hit(FAMILY_GENERIC_LOCKER, "无图标＋设备管理员＋悬浮窗＋摄像头/麦克风（远程间谍）");
            }
            if (a11y && overlay && boot && battery) {
                return hit(FAMILY_GENERIC_LOCKER, "无图标＋无障碍＋悬浮窗＋开机自启＋电池白名单（保活持久化）");
            }
            if (shell && installPkgs) {
                return hit(FAMILY_GENERIC_LOCKER, "ADB/shell 侧载＋静默安装（母体投放）");
            }
            if (shell && a11y && overlay) {
                return hit(FAMILY_GENERIC_LOCKER, "ADB/shell 侧载＋无障碍＋悬浮窗（注入即控木马）");
            }
        }
        // R9：AndroLua 生成器 + 悬浮窗/静默安装，有图标也确诊（生成器产物自带 LAUNCHER）
        if (MonitorEngine.isLuaFramework(pi)) {
            boolean overlay = hasPermission(pi, "android.permission.SYSTEM_ALERT_WINDOW");
            boolean installPkgs = hasPermission(pi, "android.permission.REQUEST_INSTALL_PACKAGES");
            if (overlay && installPkgs) {
                return hit(FAMILY_LUA_LOCKER,
                        "AndroLua 生成器框架＋悬浮窗＋静默安装（锁机生成器载体，有图标同样确诊）");
            }
        }
        return null;
    }

    private static String hit(String family, String ev) {
        return family + " ｜ " + ev;
    }

    private static boolean hasPermission(PackageInfo pi, String perm) {
        if (pi.requestedPermissions == null) return false;
        for (String p : pi.requestedPermissions) {
            if (perm.equals(p)) return true;
        }
        return false;
    }

    /** 该包是否由 ADB/shell 安装（母体经 pm install 投放子病毒的残留痕迹）。 */
    @SuppressWarnings("deprecation")
    private static boolean isShellInstalled(Context c, PackageInfo pi) {
        try {
            PackageManager pm = c.getPackageManager();
            String installer;
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                installer = pm.getInstallSourceInfo(pi.packageName).getInstallingPackageName();
            } else {
                installer = pm.getInstallerPackageName(pi.packageName);
            }
            return "com.android.shell".equals(installer);
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isStrong(String className) {
        if (className == null) return false;
        return STRONG_COMPONENTS.contains(shortName(className));
    }

    private static String shortName(String className) {
        int dot = className.lastIndexOf('.');
        return dot >= 0 ? className.substring(dot + 1) : className;
    }

    private static String family(StringBuilder evidence) {
        return FAMILY_PHISH_BRIDGE + " ｜ " + evidence;
    }
}
