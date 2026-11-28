package com.claire.guard;

import android.app.AppOpsManager;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 锁机病毒命中后的统一处置：计算冻结目标并执行冻结 + 日志 + 弹窗。
 * 两条检测路径共用：
 *  - 话术路径（OcrCaptureService）：真 OCR（录屏帧 ML Kit 中文离线）识别命中；
 *  - 覆盖窗路径（AutoGrantService）：前台可疑应用弹出全屏覆盖窗（无话术锁机）。
 */
public final class LockwareResponder {

    /** 同一目标包的命中去抖间隔。 */
    private static final long HIT_DEBOUNCE_MS = 60_000;
    private static final Map<String, Long> LAST_HIT = new HashMap<>();

    private LockwareResponder() {
    }

    /**
     * @param fgPkg 命中时的前台应用（OCR 路径可能为空串/未知）
     */
    public static void handle(final Context app, String fgPkg, int confidence) {
        handleInternal(app, fgPkg, confidence, false);
    }

    /** 全屏覆盖窗命中（无话术锁机）：同一处置流水线，仅证据文案不同。 */
    public static void handleCover(final Context app, String fgPkg) {
        handleInternal(app, fgPkg, 0, true);
    }

    private static void handleInternal(final Context app, String fgPkg,
                                       final int confidenceValue, final boolean viaCover) {
        long now = System.currentTimeMillis();
        String key = fgPkg == null ? "" : fgPkg;
        Long last = LAST_HIT.get(key);
        if (last != null && now - last < HIT_DEBOUNCE_MS) return;
        LAST_HIT.put(key, now);

        // 多步主防：锁机信号入链（与悬浮窗授予组成锁机攻击链）
        if (fgPkg != null && !fgPkg.isEmpty()) {
            BehaviorChain.record(app, fgPkg, BehaviorChain.EVT_LOCK_TEXT);
        }

        Set<String> targets = new HashSet<>();
        addTarget(app, targets, fgPkg);

        // 冻结目标只含命中的前台应用；"连坐"处置（其它评分过线/确诊/黑名单应用，
        // 以及严格模式下"前台＋已授权悬浮窗"的应用）由用户在防护设置里显式开启，
        // 两种模式都默认关闭——避免一次锁机误判批量冻结几十个正常应用。
        boolean chainPunish = Prefs.isChainPunish(app);
        if (chainPunish) {
            try {
                for (MonitorEngine.AppRisk a : MonitorEngine.scan(app)) {
                    if (a.confirmed || a.blacklisted
                            || a.score >= MonitorEngine.riskThreshold(app)) {
                        addTarget(app, targets, a.pkg);
                    }
                }
            } catch (Exception ignored) {
            }

            if (Prefs.isStrict(app)) {
                try {
                    AppOpsManager appOps =
                            (AppOpsManager) app.getSystemService(Context.APP_OPS_SERVICE);
                    PackageManager pm = app.getPackageManager();
                    for (PackageInfo pi : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
                        if (pi.requestedPermissions == null) continue;
                        boolean declared = false;
                        for (String p : pi.requestedPermissions) {
                            if ("android.permission.SYSTEM_ALERT_WINDOW".equals(p)) {
                                declared = true;
                                break;
                            }
                        }
                        if (!declared) continue;
                        try {
                            android.content.pm.ApplicationInfo ai = pm.getApplicationInfo(pi.packageName, 0);
                            int mode = appOps.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW,
                                    ai.uid, pi.packageName);
                            if (mode == AppOpsManager.MODE_ALLOWED) {
                                addTarget(app, targets, pi.packageName);
                            }
                        } catch (Exception ignored) {
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }

        targets.removeAll(Prefs.getFrozenApps(app));
        if (targets.isEmpty()) return;

        final List<String> target = new ArrayList<>(targets);
        final int conf = confidenceValue;
        // 拦截层之上压不住/杀不掉的根因：病毒自身无障碍服务在运行，可无限重建
        // TYPE_ACCESSIBILITY_OVERLAY 覆盖层（「终末神明Plus」即如此）。处置前先经
        // Shizuku 停用这些应用的无障碍服务，断掉覆盖层创建能力与读屏/模拟点击，
        // 再冻结；没有 Shizuku 通道时这一步自动跳过，不影响后续冻结。
        for (String p : target) {
            ShizukuShell.disableAccessibility(app, p);
        }
        // 立即夺取屏幕：不等冻结结果，先把防御覆盖层压上去（同层后加者居上；
        // 病毒的无障碍服务已在上面停用，无法再重建覆盖层抢回去）。
        DefenseCoverOverlay.show(app, "已拦截锁机病毒",
                "检测到锁机特征，正在停用病毒无障碍服务并冻结应用…\n目标：" + target);
        // 防御介入：Toast 立即告知（处置动作在后台执行）
        toastIntervene(app, target.toString());
        // 冻结通道：Shizuku 直跑（pm disable-user），不再走 Dhizuku（绑定超时/掉授权
        // 导致的失败与"成功却显示失败"问题随之消失）。后台线程执行，完成后刷新覆盖层。
        new Thread(new Runnable() {
            @Override
            public void run() {
                int n = 0;
                for (String p : target) {
                    if (ShizukuShell.disableUser(app, p)) n++;
                }
                if (n > 0) {
                    Prefs.addFrozenApps(app, target);
                    if (viaCover) {
                        Prefs.addLog(app, "锁机防护：检测到覆盖全屏的无内容窗口（无话术锁机特征），已冻结 "
                                + n + " 个应用：" + target);
                        AlertHelper.show(app,
                                "疾风反病毒 · 锁机病毒已拦截",
                                "检测到「" + fgPkg + "」弹出覆盖全屏的无内容窗口（无话术锁机手法），"
                                        + "已立即冻结 " + n + " 个可疑应用。\n\n"
                                        + "被冻结的应用无法再弹出锁屏界面。确认无毒后，回到主界面点「一键解冻全部」恢复；"
                                        + "也可在「应用信息」中直接卸载木马。",
                                target.get(0));
                        DefenseCoverOverlay.show(app, "已拦截无话术锁机",
                                "检测到全屏覆盖窗压屏，已冻结 " + n + " 个可疑应用：\n" + target);
                    } else {
                        Prefs.addLog(app, "锁机防护：检测到锁机病毒文字（置信度 " + conf + "%），已冻结 "
                                + n + " 个应用：" + target);
                        AlertHelper.show(app,
                                "疾风反病毒 · 锁机病毒已拦截",
                                "检测到锁机病毒文字（置信度 " + conf + "%），已立即冻结 " + n
                                        + " 个可疑应用（含当前前台应用）。\n\n"
                                        + "被冻结的应用无法再弹出锁屏界面。确认无毒后，回到主界面点「一键解冻全部」恢复；"
                                        + "也可在「应用信息」中直接卸载木马。",
                                target.get(0));
                        DefenseCoverOverlay.show(app, "已拦截锁机病毒",
                                "置信度 " + conf + "%，已冻结 " + n + " 个可疑应用：\n" + target);
                    }
                    return;
                }
                Prefs.addLog(app, "锁机防护：检测到锁机特征"
                        + (viaCover ? "（全屏覆盖窗）" : "（置信度 " + conf + "%）")
                        + "，但冻结失败（Shizuku 通道），请立即手动卸载：" + target);
                // 冻结失败也必须保持屏幕接管：病毒无障碍服务已停用、进程已被结束，
                // 覆盖层仍然压在上面，用户至少能看清处置结果并按提示卸载
                DefenseCoverOverlay.show(app, "已拦截锁机病毒（冻结失败）",
                        "已停用病毒无障碍服务并结束其进程，但冻结通道不可用。\n"
                                + "目标：" + target + "\n请立即在应用信息中卸载该应用。");
            }
        }, "lockware-freeze").start();
    }

    /** 防御介入 Toast（主线程）。 */
    private static void toastIntervene(final Context app, final String detail) {
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                try {
                    Toast.makeText(app, "🛡 疾风反病毒 · 防御介入：" + detail,
                            Toast.LENGTH_LONG).show();
                } catch (Exception ignored) {
                }
            }
        });
    }

    /**
     * 防御介入入口（确诊应用处置后调用）：Toast 告知 + 悬浮窗覆盖层压住病毒页面。
     */
    public static void intervene(final Context app, final String pkg,
                                 final String label, final String evidence) {
        toastIntervene(app, "已处置确诊木马「" + label + "」");
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                DefenseCoverOverlay.show(app, "已处置确诊木马「" + label + "」",
                        evidence + "\n\n已吊销危险权限、拆除防卸载组件并终止进程。"
                                + "如页面仍被病毒占据，请立即重启手机后卸载该应用。");
            }
        });
    }

    private static void addTarget(Context app, Set<String> out, String pkg) {
        if (MonitorEngine.isFreezeCandidate(app, pkg)) out.add(pkg);
    }
}
