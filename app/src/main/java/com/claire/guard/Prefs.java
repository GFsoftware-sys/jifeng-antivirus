package com.claire.guard;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class Prefs {

    private static final String NAME = "antivirus";
    private static final String KEY_PROTECT = "protect";
    private static final String KEY_HEURISTIC = "heuristic";
    private static final String KEY_BEHAVIOR = "behavior";
    private static final String KEY_LOG = "log";
    private static final String KEY_OCR = "ocr";
    /** 壁纸防护（检测引擎：默认开启）。 */
    private static final String KEY_WALLPAPER = "wallpaper_guard";
    /** 文件反加密（默认随模式：日常关、严格开）。 */
    private static final String KEY_FILE_GUARD = "file_guard";
    private static final String KEY_FROZEN = "frozen_apps";
    /** 被判定为恶意的无障碍服务所属包：禁止"无障碍防护"把它们重新启用。 */
    private static final String KEY_A11Y_BLOCKED = "a11y_blocked_pkgs";
    private static final String KEY_WHITELIST = "whitelist";
    private static final String KEY_BLACKLIST = "blacklist";
    private static final String KEY_MODE = "mode";
    /** 护盾自保护：设备管理员激活对话框是否已自动弹出过（一次性，取消后不再打扰）。 */
    private static final String KEY_ADMIN_PROMPTED = "admin_prompted";
    /** Dhizuku 设备主人的卸载封锁是否已生效（设备管理员激活不了时的防卸载兜底）。 */
    private static final String KEY_DHIZUKU_SELF_PROTECT = "dhizuku_self_protect";
    /** 紧急介入触发键位序列：U=音量加 D=音量减，默认 加→减→加。 */
    private static final String KEY_VOLUME_TRIGGER = "volume_trigger";
    public static final String VOLUME_TRIGGER_DEFAULT = "UDU";
    /** 音量压制阈值（百分比，防护设置可调）。 */
    private static final String KEY_VOLUME_CAP = "volume_cap";
    public static final int VOLUME_CAP_DEFAULT = 5;

    // ---------- 处置方式（防护设置 → 处置方式） ----------
    /** 处置方式：Dhizuku 断权 + 冻结（默认）。 */
    public static final String DISPOSAL_DHIZUKU_FREEZE = "dhizuku_freeze";
    /** 处置方式：Dhizuku（设备主人）冻结后强制删除。 */
    public static final String DISPOSAL_DO_DELETE = "do_delete";
    /** 处置方式：Shizuku 断权 + 强制删除。 */
    public static final String DISPOSAL_SHIZUKU_DELETE = "shizuku_delete";
    /** 处置方式：Shizuku 断权 + 冻结（pm disable-user）。 */
    public static final String DISPOSAL_SHIZUKU_FREEZE = "shizuku_freeze";
    /** 处置方式：仅吊销危险权限 + 结束进程（不冻结不删除）。 */
    public static final String DISPOSAL_REVOKE_ONLY = "revoke_only";
    private static final String KEY_DISPOSAL = "disposal_mode";
    /** 日常模式 */
    public static final String MODE_DAILY = "daily";
    /** 严格模式 */
    public static final String MODE_STRICT = "strict";
    // ---------- 高危命令拦截 ----------
    /** 命令拦截模块总开关。 */
    private static final String KEY_SHIELD = "shield";
    /** 中危（可疑编码）默认阻止后是否弹页二次确认；关闭则仅通知不弹页。 */
    private static final String KEY_SHIELD_MED_CONFIRM = "shield_medium_confirm";
    /** 短期豁免表：JSON 数组 [{f:指纹,e:过期毫秒}]，"本次放行"写入，24h 内同指纹不重复弹页。 */
    private static final String KEY_SHIELD_EXEMPT = "shield_exempt";
    /** 拦截 JSON 行日志（结构化日志，环形上限 300 行）。 */
    private static final String KEY_SHIELD_LOG = "shield_log";
    /** 拦截统计：{ "yyyy-MM-dd": {total,enc,plain,med,allow} } 保留 14 天。 */
    private static final String KEY_SHIELD_STATS = "shield_stats";
    private static final int SHIELD_LOG_MAX = 300;

    private static SharedPreferences sp(Context c) {
        return c.getSharedPreferences(NAME, Context.MODE_PRIVATE);
    }

    public static boolean isProtect(Context c) { return sp(c).getBoolean(KEY_PROTECT, true); }
    public static boolean isHeuristic(Context c) { return sp(c).getBoolean(KEY_HEURISTIC, true); }
    public static boolean isMonitor(Context c) { return sp(c).getBoolean(KEY_BEHAVIOR, true); }

    public static void setProtect(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_PROTECT, v).apply();
        addLog(c, v ? "开启实时防护" : "关闭实时防护");
    }

    public static void setHeuristic(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_HEURISTIC, v).apply();
        addLog(c, (v ? "启用" : "停用") + "启发式引擎");
    }

    public static void setMonitor(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_BEHAVIOR, v).apply();
        addLog(c, (v ? "开启" : "关闭") + "行为与权限监控");
    }

    /**
     * 防护总开关联动：一次写入全部防护设置。
     * 关闭 = 关闭所有防护（启发式、行为监控、锁机防护、壁纸防护、高危命令拦截），
     * 开启 = 打开全部对应子开关。
     */
    public static void setAllProtection(Context c, boolean v) {
        android.content.SharedPreferences.Editor e = sp(c).edit()
                .putBoolean(KEY_PROTECT, v)
                .putBoolean(KEY_HEURISTIC, v)
                .putBoolean(KEY_BEHAVIOR, v)
                .putBoolean(KEY_OCR, v)
                .putBoolean(KEY_WALLPAPER, v)
                .putBoolean(KEY_SHIELD, v);
        if (v) {
            // 开启总开关：文件反加密回到"随模式"默认（日常关、严格开），不强行打开
            e.remove(KEY_FILE_GUARD);
        } else {
            e.putBoolean(KEY_FILE_GUARD, false);
        }
        e.apply();
        addLog(c, v ? "开启实时防护（全部防护设置已开启）"
                    : "关闭实时防护（全部防护设置已联动关闭）");
    }

    /** 锁机病毒防护（原OCR监控）：话术文字 + 全屏覆盖窗双检测，默认开启。 */
    public static boolean isOcr(Context c) { return sp(c).getBoolean(KEY_OCR, true); }

    public static void setOcr(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_OCR, v).apply();
        addLog(c, (v ? "启用" : "停用") + "锁机病毒防护");
    }

    /**
     * 锁机拦截"连坐"处置：命中锁机病毒时是否把其它评分过线/确诊/黑名单应用一并冻结。
     * 两种模式都默认关闭（只处置命中的前台应用），由用户在防护设置里自行开启。
     */
    private static final String KEY_CHAIN_PUNISH = "chain_punish";

    public static boolean isChainPunish(Context c) {
        return sp(c).getBoolean(KEY_CHAIN_PUNISH, false);
    }

    public static void setChainPunish(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_CHAIN_PUNISH, v).apply();
        addLog(c, v
                ? "已开启锁机拦截连坐：命中锁机病毒时将一并处置其它评分过线的应用"
                : "已关闭锁机拦截连坐：命中锁机病毒时只处置当前前台应用");
    }

    /** 扩展模式：处置是否同步给 AxManager 插件（默认关闭，需先装好插件）。 */
    private static final String KEY_EXTENSION_MODE = "extension_mode";

    /** 检测到威胁时的响应方式：freeze=立即冻结，prompt=悬浮窗提示用户（默认）。 */
    public static final String THREAT_FREEZE = "freeze";
    public static final String THREAT_PROMPT = "prompt";
    private static final String KEY_THREAT_ACTION = "threat_action";

    /** 新应用第一次运行时是否先做一次检测（默认开启）。 */
    private static final String KEY_FIRST_RUN_CHECK = "first_run_check";

    public static String getThreatAction(Context c) {
        return sp(c).getString(KEY_THREAT_ACTION, THREAT_PROMPT);
    }

    public static void setThreatAction(Context c, String v) {
        sp(c).edit().putString(KEY_THREAT_ACTION, v).apply();
        addLog(c, THREAT_PROMPT.equals(v)
                ? "威胁响应：检测到威胁时弹出悬浮窗提示用户"
                : "威胁响应：检测到威胁时立即冻结");
    }

    public static boolean isFirstRunCheck(Context c) {
        return sp(c).getBoolean(KEY_FIRST_RUN_CHECK, true);
    }

    /** 已做过「首次运行检测」的应用集合。 */
    private static final String KEY_FIRST_RUN_CHECKED = "first_run_checked";

    public static Set<String> getFirstRunChecked(Context c) {
        return new HashSet<>(sp(c).getStringSet(KEY_FIRST_RUN_CHECKED, Collections.emptySet()));
    }

    public static void addFirstRunChecked(Context c, String pkg) {
        Set<String> s = getFirstRunChecked(c);
        if (s.add(pkg)) {
            sp(c).edit().putStringSet(KEY_FIRST_RUN_CHECKED, s).apply();
        }
    }

    public static void setFirstRunCheck(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_FIRST_RUN_CHECK, v).apply();
        addLog(c, v ? "已开启：新应用第一次运行时先检测" : "已关闭：新应用第一次运行不额外检测");
    }

    public static boolean isExtensionMode(Context c) {
        return sp(c).getBoolean(KEY_EXTENSION_MODE, false);
    }

    public static void setExtensionMode(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_EXTENSION_MODE, v).apply();
        addLog(c, v
                ? "已开启扩展模式：处置将同步给 AxManager 插件做持久压制"
                : "已关闭扩展模式：通知插件解除全部持久压制");
    }

    /**
     * 高级打断：扩展模式插件是否允许按「短时间内反复自启」封堵可疑应用。
     * 默认开启；只处理疾风判定的可疑应用，不按自启次数误杀普通应用。
     */
    private static final String KEY_PLUGIN_BEHAVIOR_KILL = "plugin_behavior_kill";

    public static boolean isPluginBehaviorKill(Context c) {
        return sp(c).getBoolean(KEY_PLUGIN_BEHAVIOR_KILL, true);
    }

    public static void setPluginBehaviorKill(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_PLUGIN_BEHAVIOR_KILL, v).apply();
        addLog(c, v
                ? "高级打断已开启：插件只对疾风判定的可疑应用按自启次数封堵"
                : "高级打断已关闭：插件不再按自启次数封堵应用");
    }

    /**
     * 10 次处置升级：同一可疑应用被拦截后仍反复自启达到阈值时，
     * 插件冻结 + 循环强停，主程序强制卸载。默认开启。
     */
    private static final String KEY_QUARANTINE_UPGRADE = "quarantine_upgrade";

    public static boolean isQuarantineUpgrade(Context c) {
        return sp(c).getBoolean(KEY_QUARANTINE_UPGRADE, true);
    }

    public static void setQuarantineUpgrade(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_QUARANTINE_UPGRADE, v).apply();
        addLog(c, v
                ? "10 次处置升级已开启：达到阈值后冻结 + 循环强停 + 强制卸载"
                : "10 次处置升级已关闭：只做基础封堵，不升级为强制卸载");
    }

    /**
     * 安装即深度分析：新装/更新应用时拆包检查 DEX、资产与签名基线。
     * 默认开启；关闭后只做 Manifest 特征匹配，不读 APK、不做签名比对。
     */
    private static final String KEY_DEEP_INSTALL_SCAN = "deep_install_scan";

    public static boolean isDeepInstallScan(Context c) {
        return sp(c).getBoolean(KEY_DEEP_INSTALL_SCAN, true);
    }

    public static void setDeepInstallScan(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_DEEP_INSTALL_SCAN, v).apply();
        addLog(c, v
                ? "安装即深度分析已开启：新装/更新应用将拆包检查 DEX、资产与签名变化"
                : "安装即深度分析已关闭：新装应用只做清单特征匹配");
    }

    /** 录屏授权被用户拒绝的标记：不再每次进主页自动弹授权框（话术检测走真 OCR，
     *  拒授权后只剩覆盖窗检测，防护开关本身保持开启）。 */
    private static final String KEY_OCR_SKIP = "ocr_capture_skip";

    public static boolean isOcrCaptureSkip(Context c) {
        return sp(c).getBoolean(KEY_OCR_SKIP, false);
    }

    public static void setOcrCaptureSkip(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_OCR_SKIP, v).apply();
    }

    /** 壁纸防护默认开启：拦截灰名单/确诊/黑名单应用把壁纸替换为恐吓图片。 */
    public static boolean isWallpaperGuard(Context c) { return sp(c).getBoolean(KEY_WALLPAPER, true); }

    /**
     * 文件反加密：日常模式默认关闭、严格模式默认开启（用户手动设置过则以设置为准）。
     * 开启后释放蜜罐文件，被加密即溯源冻结加密应用并尝试恢复。
     */
    public static boolean isFileGuard(Context c) {
        SharedPreferences p = sp(c);
        if (p.contains(KEY_FILE_GUARD)) return p.getBoolean(KEY_FILE_GUARD, false);
        return isStrict(c);
    }

    public static void setFileGuard(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_FILE_GUARD, v).apply();
        addLog(c, (v ? "启用" : "停用") + "文件反加密");
    }

    public static void setWallpaperGuard(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_WALLPAPER, v).apply();
        addLog(c, (v ? "启用" : "停用") + "壁纸防护");
    }

    public static Set<String> getFrozenApps(Context c) {
        Set<String> raw = sp(c).getStringSet(KEY_FROZEN, Collections.emptySet());
        Set<String> out = new HashSet<>(raw);
        // 自身绝不进入冻结名单：旧版本曾把自己的包误判成确诊木马并冻结，这里一并清掉残留
        out.remove(c.getPackageName());
        return out;
    }

    public static void addFrozenApps(Context c, Collection<String> pkgs) {
        Set<String> s = getFrozenApps(c);
        s.addAll(pkgs);
        s.remove(c.getPackageName());
        sp(c).edit().putStringSet(KEY_FROZEN, s).apply();
    }

    public static void clearFrozenApps(Context c) {
        sp(c).edit().remove(KEY_FROZEN).apply();
    }

    /** 从冻结名单移除单个包（处置方式为"强删"且删除成功时调用）。 */
    public static void removeFrozenApp(Context c, String pkg) {
        Set<String> s = getFrozenApps(c);
        if (!s.remove(pkg)) return;
        sp(c).edit().putStringSet(KEY_FROZEN, s).apply();
    }

    // ---------- 恶意无障碍包名单 ----------

    /** 记录一个已被判定为恶意的无障碍服务所属包（无障碍防护不会把它重新启用）。 */
    public static void addA11yBlocked(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty() || pkg.equals(c.getPackageName())) return;
        Set<String> s = new HashSet<>(sp(c).getStringSet(KEY_A11Y_BLOCKED, Collections.emptySet()));
        if (s.add(pkg)) sp(c).edit().putStringSet(KEY_A11Y_BLOCKED, s).apply();
    }

    public static void removeA11yBlocked(Context c, String pkg) {
        Set<String> s = new HashSet<>(sp(c).getStringSet(KEY_A11Y_BLOCKED, Collections.emptySet()));
        if (s.remove(pkg)) sp(c).edit().putStringSet(KEY_A11Y_BLOCKED, s).apply();
    }

    public static boolean isA11yBlocked(Context c, String pkg) {
        return sp(c).getStringSet(KEY_A11Y_BLOCKED, Collections.emptySet()).contains(pkg);
    }

    // ---------- 白名单 ----------

    /** 是否在白名单内。加白应用被自动防护整体跳过（不评分/不查杀/不冻结）。 */
    public static boolean isWhitelisted(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        return sp(c).getStringSet(KEY_WHITELIST, Collections.emptySet()).contains(pkg);
    }

    public static Set<String> getWhitelist(Context c) {
        return new HashSet<>(sp(c).getStringSet(KEY_WHITELIST, Collections.emptySet()));
    }

    public static boolean addWhitelist(Context c, String pkg) {
        Set<String> s = getWhitelist(c);
        if (!s.add(pkg)) return false;
        sp(c).edit().putStringSet(KEY_WHITELIST, s).apply();
        return true;
    }

    public static boolean removeWhitelist(Context c, String pkg) {
        Set<String> s = getWhitelist(c);
        if (!s.remove(pkg)) return false;
        sp(c).edit().putStringSet(KEY_WHITELIST, s).apply();
        return true;
    }

    // ---------- 引导与默认白名单 ----------

    private static final String KEY_GUIDE_SHOWN = "guide_shown";
    private static final String KEY_DEFAULT_WHITELIST = "default_whitelist_applied";
    private static final String KEY_INTEGRITY_CHECKED = "integrity_checked";

    /** 引导页只在第一次启动时弹一次。 */
    public static boolean isGuideShown(Context c) {
        return sp(c).getBoolean(KEY_GUIDE_SHOWN, false);
    }

    public static void markGuideShown(Context c) {
        sp(c).edit().putBoolean(KEY_GUIDE_SHOWN, true).apply();
    }

    /** 首次引导完成后的安装包自校验只执行一次。 */
    public static boolean isIntegrityChecked(Context c) {
        return sp(c).getBoolean(KEY_INTEGRITY_CHECKED, false);
    }

    public static void markIntegrityChecked(Context c) {
        sp(c).edit().putBoolean(KEY_INTEGRITY_CHECKED, true).apply();
    }

    public static boolean isDefaultWhitelistApplied(Context c) {
        return sp(c).getBoolean(KEY_DEFAULT_WHITELIST, false);
    }

    public static void markDefaultWhitelistApplied(Context c) {
        sp(c).edit().putBoolean(KEY_DEFAULT_WHITELIST, true).apply();
    }

    // ---------- 黑名单 ----------

    /** 是否在黑名单内。拉黑 = 用户确认威胁：无视评分，两模式都自动拦截。白名单优先于黑名单。 */
    public static boolean isBlacklisted(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        return sp(c).getStringSet(KEY_BLACKLIST, Collections.emptySet()).contains(pkg);
    }

    public static Set<String> getBlacklist(Context c) {
        return new HashSet<>(sp(c).getStringSet(KEY_BLACKLIST, Collections.emptySet()));
    }

    public static boolean addBlacklist(Context c, String pkg) {
        Set<String> s = getBlacklist(c);
        if (!s.add(pkg)) return false;
        sp(c).edit().putStringSet(KEY_BLACKLIST, s).apply();
        // 扩展模式：把黑名单快照同步给 AxManager 插件，新装命中即自动封堵
        try { AxeronBridge.syncBlacklist(c); } catch (Throwable ignored) { }
        return true;
    }

    public static boolean removeBlacklist(Context c, String pkg) {
        Set<String> s = getBlacklist(c);
        if (!s.remove(pkg)) return false;
        sp(c).edit().putStringSet(KEY_BLACKLIST, s).apply();
        try { AxeronBridge.syncBlacklist(c); } catch (Throwable ignored) { }
        return true;
    }

    public static String getMode(Context c) {
        return sp(c).getString(KEY_MODE, MODE_DAILY);
    }

    public static boolean isStrict(Context c) {
        return MODE_STRICT.equals(getMode(c));
    }

    public static boolean isAdminPrompted(Context c) {
        return sp(c).getBoolean(KEY_ADMIN_PROMPTED, false);
    }

    public static void markAdminPrompted(Context c) {
        sp(c).edit().putBoolean(KEY_ADMIN_PROMPTED, true).apply();
    }

    /** 紧急介入触发键位序列（清洗非法值并回退默认：仅 U/D、长度 2~6）。 */
    public static String getVolumeTrigger(Context c) {
        String s = sp(c).getString(KEY_VOLUME_TRIGGER, VOLUME_TRIGGER_DEFAULT);
        if (s == null) return VOLUME_TRIGGER_DEFAULT;
        s = s.replaceAll("[^UD]", "");
        return (s.length() >= 2 && s.length() <= 6) ? s : VOLUME_TRIGGER_DEFAULT;
    }

    public static void setVolumeTrigger(Context c, String v) {
        sp(c).edit().putString(KEY_VOLUME_TRIGGER, v).apply();
        addLog(c, "紧急介入触发键位已改为：" + describeVolumeTrigger(v) + "（1.2 秒内按完）");
    }

    // ---------- 音量压制阈值 ----------

    /** 音量压制阈值百分比（默认 5%）：紧急介入时超过该比例的音量立即压回。 */
    public static int getVolumeCap(Context c) {
        int v = sp(c).getInt(KEY_VOLUME_CAP, VOLUME_CAP_DEFAULT);
        return Math.max(0, Math.min(50, v));
    }

    public static void setVolumeCap(Context c, int percent) {
        int v = Math.max(0, Math.min(50, percent));
        sp(c).edit().putInt(KEY_VOLUME_CAP, v).apply();
        addLog(c, "音量压制阈值已设为 " + v + "%");
    }

    /** 触发序列转可读文案："UDU" → "音量加 → 音量减 → 音量加"。 */
    public static String describeVolumeTrigger(String seq) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < seq.length(); i++) {
            if (i > 0) sb.append(" → ");
            sb.append(seq.charAt(i) == 'U' ? "音量加" : "音量减");
        }
        return sb.toString();
    }

    // ---------- 处置方式 ----------

    /** 当前处置方式（默认 Dhizuku 断权 + 冻结）。 */
    public static String getDisposalMode(Context c) {
        String v = sp(c).getString(KEY_DISPOSAL, DISPOSAL_DHIZUKU_FREEZE);
        if (v == null || v.isEmpty()) return DISPOSAL_DHIZUKU_FREEZE;
        return v;
    }

    public static void setDisposalMode(Context c, String v) {
        sp(c).edit().putString(KEY_DISPOSAL, v).apply();
        addLog(c, "处置方式已改为：" + describeDisposalMode(v));
    }

    /** 处置方式的可读名称（执行通道已统一为 Shizuku shell，描述与实现保持一致）。 */
    public static String describeDisposalMode(String v) {
        if (v == null) return "冻结：Shizuku / Dhizuku 自动";
        switch (v) {
            case DISPOSAL_DO_DELETE:
                return "强制删除：Shizuku / Dhizuku 自动";
            case DISPOSAL_SHIZUKU_DELETE:
                return "强制删除：Shizuku 优先";
            case DISPOSAL_SHIZUKU_FREEZE:
                return "冻结：Shizuku 优先";
            case DISPOSAL_REVOKE_ONLY:
                return "仅吊销/阻断权限 + 结束进程";
            case DISPOSAL_DHIZUKU_FREEZE:
            default:
                return "冻结：Shizuku / Dhizuku 自动（默认）";
        }
    }

    public static void setMode(Context c, String mode) {
        // 阈值管理只改变判定阈值：切换前固化文件蜜罐的当前值，
        // 避免「严格模式默认开蜜罐」这类副作用跟着阈值一起变。
        boolean oldFileGuard = isFileGuard(c);
        sp(c).edit().putString(KEY_MODE, mode).apply();
        if (!sp(c).contains(KEY_FILE_GUARD)) {
            sp(c).edit().putBoolean(KEY_FILE_GUARD, oldFileGuard).apply();
        }
        addLog(c, "已切换为「" + (MODE_STRICT.equals(mode) ? "严格" : "日常") + "模式」"
                + (MODE_STRICT.equals(mode)
                ? "：阈值由 7 降至 4，处置动作不变"
                : "：阈值 7，处置动作与严格模式一致"));
    }

    public static List<String> getLogs(Context c) {
        List<String> list = new ArrayList<>();
        String raw = sp(c).getString(KEY_LOG, "").trim();
        if (!raw.isEmpty()) {
            for (String line : raw.split("\n")) list.add(line);
        }
        return list;
    }

    /** 待开机复核的已处置包：即使没开扩展模式，重启后也要复查是否复活。 */
    private static final String KEY_PENDING_DISPOSE = "pending_dispose";

    public static Set<String> getPendingDispose(Context c) {
        return new HashSet<>(sp(c).getStringSet(KEY_PENDING_DISPOSE, Collections.emptySet()));
    }

    public static void addPendingDispose(Context c, String pkg) {
        Set<String> s = getPendingDispose(c);
        if (s.add(pkg)) {
            sp(c).edit().putStringSet(KEY_PENDING_DISPOSE, s).apply();
            AxeronBridge.syncSuspects(c);
        }
    }

    public static void removePendingDispose(Context c, String pkg) {
        Set<String> s = getPendingDispose(c);
        if (s.remove(pkg)) {
            sp(c).edit().putStringSet(KEY_PENDING_DISPOSE, s).apply();
            AxeronBridge.syncSuspects(c);
        }
    }

    // ---------- 插件拦截计数：达到阈值后升级为强制卸载 ----------

    /** 同一应用被插件拦截后仍自启的次数达到该值，主程序强制卸载。 */
    public static final int QUARANTINE_THRESHOLD = 10;
    private static final String KEY_PLUGIN_INTERCEPT_PREFIX = "plugin_intercept_";

    public static int bumpPluginIntercept(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return 0;
        String key = KEY_PLUGIN_INTERCEPT_PREFIX + pkg;
        int n = sp(c).getInt(key, 0) + 1;
        sp(c).edit().putInt(key, n).apply();
        return n;
    }

    public static int getPluginIntercept(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return 0;
        return sp(c).getInt(KEY_PLUGIN_INTERCEPT_PREFIX + pkg, 0);
    }

    public static void clearPluginIntercept(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        sp(c).edit().remove(KEY_PLUGIN_INTERCEPT_PREFIX + pkg).apply();
    }

    /** 写日志：synchronized 防止多线程并发时 read-modify-write 互相覆盖丢行。 */
    public static synchronized void addLog(Context c, String msg) {
        String line = new SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(new Date()) + "  " + msg;
        String raw = sp(c).getString(KEY_LOG, "").trim();
        sp(c).edit().putString(KEY_LOG, raw.isEmpty() ? line : raw + "\n" + line).apply();
    }

    // ---------- 高危命令拦截：开关 / 豁免 / 日志 / 统计 ----------

    public static boolean isShield(Context c) {
        return sp(c).getBoolean(KEY_SHIELD, true);
    }

    public static void setShield(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_SHIELD, v).apply();
        addLog(c, (v ? "开启" : "关闭") + "高危命令拦截");
    }

    public static boolean isShieldMediumConfirm(Context c) {
        return sp(c).getBoolean(KEY_SHIELD_MED_CONFIRM, true);
    }

    public static void setShieldMediumConfirm(Context c, boolean v) {
        sp(c).edit().putBoolean(KEY_SHIELD_MED_CONFIRM, v).apply();
        addLog(c, (v ? "启用" : "关闭") + "可疑编码命令二次确认弹页");
    }

    private static JSONArray exemptArr(Context c) {
        String raw = sp(c).getString(KEY_SHIELD_EXEMPT, "[]");
        try {
            return new JSONArray(raw);
        } catch (Exception e) {
            return new JSONArray();
        }
    }

    /** 命令指纹是否在 24h 短期豁免表内（未过期）。 */
    public static boolean isExempt(Context c, String fp) {
        if (fp == null || fp.isEmpty()) return false;
        try {
            JSONArray arr = exemptArr(c);
            long now = System.currentTimeMillis();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null && fp.equals(o.optString("f")) && o.optLong("e") > now) return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /** 写入短期豁免（hours 小时内同指纹命令不再弹页但仍记日志）。清洗过期项，上限 100 条。 */
    public static void addExempt(Context c, String fp, int hours) {
        if (fp == null || fp.isEmpty()) return;
        try {
            JSONArray arr = exemptArr(c);
            long now = System.currentTimeMillis();
            JSONArray fresh = new JSONArray();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null && o.optLong("e") > now && !fp.equals(o.optString("f"))) fresh.put(o);
            }
            JSONObject add = new JSONObject();
            add.put("f", fp).put("e", now + hours * 3600_000L);
            fresh.put(add);
            while (fresh.length() > 100) fresh.remove(fresh.length() - 1);
            sp(c).edit().putString(KEY_SHIELD_EXEMPT, fresh.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    /** 追加一行拦截 JSON 日志（环形上限 300 行，超出丢最旧）。 */
    public static void addShieldLog(Context c, String jsonLine) {
        String raw = sp(c).getString(KEY_SHIELD_LOG, "").trim();
        List<String> lines = new ArrayList<>();
        if (!raw.isEmpty()) {
            for (String l : raw.split("\n")) {
                if (!l.trim().isEmpty()) lines.add(l);
            }
        }
        lines.add(jsonLine);
        while (lines.size() > SHIELD_LOG_MAX) lines.remove(0);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) sb.append('\n');
            sb.append(lines.get(i));
        }
        sp(c).edit().putString(KEY_SHIELD_LOG, sb.toString()).apply();
    }

    /** 拦截记录（新→旧，每行一条 JSON）。 */
    public static List<String> getShieldLogs(Context c) {
        List<String> list = new ArrayList<>();
        String raw = sp(c).getString(KEY_SHIELD_LOG, "").trim();
        if (!raw.isEmpty()) {
            for (String line : raw.split("\n")) {
                if (!line.trim().isEmpty()) list.add(line);
            }
        }
        Collections.reverse(list);
        return list;
    }

    public static void clearShieldLogs(Context c) {
        sp(c).edit().remove(KEY_SHIELD_LOG).apply();
        addLog(c, "已清空命令拦截记录");
    }

    /**
     * 累计拦截统计：按天分桶 {total/enc/plain/med/allow}，保留最近 14 天。
     * level/cat/action 仅用于分桶归类，统计键固定五个。
     */
    public static void recordShieldStat(Context c, String day, String level, String cat, String action) {
        try {
            if (day == null) {
                day = new SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(new Date());
            }
            JSONObject all;
            try {
                all = new JSONObject(sp(c).getString(KEY_SHIELD_STATS, "{}"));
            } catch (Exception e) {
                all = new JSONObject();
            }
            JSONObject d = all.optJSONObject(day);
            if (d == null) d = new JSONObject();
            bump(d, "total");
            if (CommandShieldEvent.CAT_ENC.equals(cat)) bump(d, "enc");
            if (CommandShieldEvent.CAT_PLAIN.equals(cat)) bump(d, "plain");
            if (CommandShieldEvent.LEVEL_MED.equals(level)) bump(d, "med");
            if (CommandShieldEvent.ACTION_ALLOW_ONCE.equals(action)
                    || CommandShieldEvent.ACTION_EXEMPT.equals(action)) bump(d, "allow");
            all.put(day, d);
            while (all.length() > 14) all.remove(all.keys().next());
            sp(c).edit().putString(KEY_SHIELD_STATS, all.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    private static void bump(JSONObject o, String k) {
        try {
            o.put(k, o.optInt(k) + 1);
        } catch (Exception ignored) {
        }
    }

    /** 原始统计 JSON（由统计视图解析渲染）。 */
    public static String getShieldStatsJson(Context c) {
        return sp(c).getString(KEY_SHIELD_STATS, "{}");
    }
}