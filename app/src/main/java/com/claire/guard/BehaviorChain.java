package com.claire.guard;

import android.content.Context;

import java.util.ArrayDeque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 多步主防：行为链关联引擎（电脑杀软"多步主防"的 Android 落地版）。
 *
 * 单个动作拆开看都合法（装包、切前台、开悬浮窗、播放音频），
 * 组合起来才构成恶意语义。本引擎把散落在各检测组件里的运行时事件
 * 按包名聚成时间线，识别攻击链，链上得分并入 MonitorEngine 启发式总分
 * —— 与静态评分双向联动（链上加成分、静态高分再放大链信号）。
 *
 * 负载约束（设计红线，改动前先读）：
 *  - 零新增轮询：全部事件由既有组件的回调/既有扫描循环"顺路"投递；
 *  - 内存封顶：每包事件环 ≤32 条，包数 ≤128（超限淘汰最久插入的包），
 *    24h 前的过期事件在插入/查询时惰性清理，最坏占用约 300KB；
 *  - 计算为 O(事件数) 的窗口匹配，单次微秒级；无 IO、无网络、无唤醒锁。
 */
public final class BehaviorChain {

    // ---- 运行时事件类型（由各检测组件埋点投递） ----
    /** 装包/更新落地（InstallWatchReceiver）。 */
    public static final int EVT_INSTALL = 0;
    /** 切到前台（AutoGrantService 无障碍跟踪）。 */
    public static final int EVT_FOREGROUND = 1;
    /** 悬浮窗实际授予，AppOps 核实非仅声明（MonitorService 扫描顺路检查）。 */
    public static final int EVT_OVERLAY_ON = 2;
    /** 锁机文字/话术命中（LockwareResponder 两路径共用埋点）。 */
    public static final int EVT_LOCK_TEXT = 3;
    /** 音量强拉骚扰（AudioHarassWatcher）。 */
    public static final int EVT_VOLUME_HARASS = 4;
    /** 被终止进程后复活 = 守护进程存在（MonitorEngine.cut 复活探测）。 */
    public static final int EVT_REVIVE = 5;
    /** 批量改写/加密文件（FileGuard 蜜罐命中或勒索扩展名风暴）。 */
    public static final int EVT_RANSOM = 6;

    /** 事件保留窗口：超龄事件惰性清理。 */
    private static final long RETENTION_MS = 24L * 60 * 60 * 1000;
    /** 每包事件环上限。 */
    private static final int MAX_EVENTS_PER_PKG = 32;
    /** 跟踪的包数上限（超限淘汰最久插入的包）。 */
    private static final int MAX_PKGS = 128;
    /** 同类型事件去抖（前台事件除外，其单独 2s 去抖）。 */
    private static final long TYPE_DEDUPE_MS = 30 * 60 * 1000;
    private static final long FG_DEBOUNCE_MS = 2000;

    /** 锁机链窗口：悬浮窗授予与锁机话术/音量骚扰须在 30 分钟内先后出现。 */
    private static final long LOCK_CHAIN_MS = 30 * 60 * 1000;
    /** 前台抖动窗口与次数：60 秒内 ≥8 次切前台（正常使用达不到）。 */
    private static final long FG_SPAM_WINDOW_MS = 60_000;
    private static final int FG_SPAM_LIMIT = 8;

    /** long[]{事件类型, 墙钟毫秒}。墙钟时间：事件跨进程/跨组件，须可对齐。 */
    private static final Map<String, ArrayDeque<long[]>> MAP =
            new LinkedHashMap<String, ArrayDeque<long[]>>(64, 0.75f, false) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, ArrayDeque<long[]>> eldest) {
                    return size() > MAX_PKGS;
                }
            };

    private BehaviorChain() {
    }

    /** 埋点投递。防护/监控关闭时不记录（前台等高频源在外层也无额外开销）。 */
    public static synchronized void record(Context c, String pkg, int type) {
        if (pkg == null || pkg.isEmpty()) return;
        if (pkg.equals(c.getPackageName())) return;
        if (type != EVT_REVIVE && type != EVT_RANSOM
                && (!Prefs.isProtect(c) || !Prefs.isMonitor(c))) return;

        long now = System.currentTimeMillis();
        ArrayDeque<long[]> q = MAP.get(pkg);
        if (q == null) {
            q = new ArrayDeque<>();
            MAP.put(pkg, q);
        }
        // 惰性清理过期事件（从队头——最早的事件开始）
        while (!q.isEmpty() && now - q.peekFirst()[1] > RETENTION_MS) q.pollFirst();
        // 同类型去抖：防止轮询源（如每 10s 的悬浮窗检查）刷爆事件环
        for (long[] e : q) {
            if (e[0] == type && now - e[1] < (type == EVT_FOREGROUND ? FG_DEBOUNCE_MS : TYPE_DEDUPE_MS)) {
                return;
            }
        }
        q.addLast(new long[]{type, now});
        while (q.size() > MAX_EVENTS_PER_PKG) q.pollFirst();
    }

    /**
     * 链上匹配，返回应并入启发式总分的加成（0 = 无链）。
     * 命中的链以原因文本写入 reasons（供日志/界面展示）。
     *
     * 链定义（单点合法、组合恶意）：
     *  A 锁机链 +6：悬浮窗实际授予 →（30 分钟内）锁机话术命中 或 音量强拉骚扰
     *    —— O泡果奶（静态评分 0）由本链首次可被判为高风险；
     *  B 持久化链 +5：装包 →（24 小时内）被终止进程后复活 = 存在守护进程；
     *  C 钓鱼覆盖链 +3：前台高频抖动 + 悬浮窗授予（仿 HOME/诱导覆盖弹窗）；
     *    仅抖动无悬浮窗 +2（广告刷量/伪装常驻特征）。
     */
    public static synchronized int chainBonus(String pkg, List<String> reasons) {
        ArrayDeque<long[]> q = MAP.get(pkg);
        if (q == null || q.isEmpty()) return 0;
        long now = System.currentTimeMillis();
        while (!q.isEmpty() && now - q.peekFirst()[1] > RETENTION_MS) q.pollFirst();

        boolean overlay30 = false, lock30 = false, harass30 = false;
        boolean install24 = false, revive24 = false;
        boolean ransom24 = false;
        int fg60 = 0;
        for (long[] e : q) {
            long age = now - e[1];
            if (age > LOCK_CHAIN_MS) break; // 队列按时间升序，更老的不再可能命中 30 分钟窗
            switch ((int) e[0]) {
                case EVT_OVERLAY_ON: overlay30 = true; break;
                case EVT_LOCK_TEXT: lock30 = true; break;
                case EVT_VOLUME_HARASS: harass30 = true; break;
            }
        }
        for (long[] e : q) {
            switch ((int) e[0]) {
                case EVT_INSTALL: install24 = true; break;
                case EVT_REVIVE: revive24 = true; break;
                case EVT_RANSOM: ransom24 = true; break;
                case EVT_FOREGROUND:
                    if (now - e[1] <= FG_SPAM_WINDOW_MS) fg60++;
                    break;
            }
        }

        int bonus = 0;
        if (overlay30 && (lock30 || harass30)) {
            bonus += 6;
            reasons.add("行为链：悬浮窗授予→" + (lock30 ? "锁机话术" : "音量强拉骚扰") + "（锁机攻击链）");
        }
        if (install24 && revive24) {
            bonus += 5;
            reasons.add("行为链：安装后被终止仍复活（守护进程持久化）");
        }
        if (fg60 >= FG_SPAM_LIMIT) {
            if (overlay30) {
                bonus += 3;
                reasons.add("行为链：前台高频抖动＋悬浮窗（钓鱼覆盖特征）");
            } else {
                bonus += 2;
                reasons.add("行为链：前台高频抖动（伪装常驻/刷量特征）");
            }
        }
        if (ransom24) {
            bonus += 8;
            reasons.add("行为链：24 小时内发生批量改写/加密（勒索行为）");
        }
        return bonus;
    }
}
