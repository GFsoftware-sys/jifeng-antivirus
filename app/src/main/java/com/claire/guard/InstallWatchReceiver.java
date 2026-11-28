package com.claire.guard;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;
import android.text.TextUtils;

/**
 * 主动防御：应用安装/更新即检。不等 10 秒轮询，
 * 新装包落地瞬间完成签名 + 启发式评估，命中高风险立刻切断权限并终止进程。
 */
public class InstallWatchReceiver extends BroadcastReceiver {

    /** 同一次安装的 ADDED/REPLACED 可能连发，3 秒内同包同版本只做一次深度分析。 */
    private static String lastPkg = "";
    private static int lastVersion = -1;
    private static long lastAt;

    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if (!Intent.ACTION_PACKAGE_ADDED.equals(action)
                && !Intent.ACTION_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        if (intent.getData() == null) return;
        final String pkg = intent.getData().getSchemeSpecificPart();
        if (pkg == null || pkg.equals(context.getPackageName())) return;
        if (!Prefs.isProtect(context) || !Prefs.isMonitor(context)) return;

        final Context app = context.getApplicationContext();
        // 深度静默期解除：装包是最高优先级事件，立即唤醒轮询（装包即检本身不受影响）
        MonitorService.wakeForInstall(app);
        new Thread(new Runnable() {
            @Override
            public void run() {
                int versionCode = 0;
                try {
                    versionCode = context.getPackageManager()
                            .getPackageInfo(pkg, 0).versionCode;
                } catch (Exception ignored) {
                }
                synchronized (InstallWatchReceiver.class) {
                    long now = SystemClock.elapsedRealtime();
                    if (pkg.equals(lastPkg) && versionCode == lastVersion
                            && now - lastAt < 3000) {
                        return;
                    }
                    lastPkg = pkg;
                    lastVersion = versionCode;
                    lastAt = now;
                }
                // 多步主防：装包落地即记链上事件（与后续复活/锁机信号组成攻击链）
                BehaviorChain.record(app, pkg, BehaviorChain.EVT_INSTALL);
                // 深度分析开关：关闭时退回纯清单特征，不读 APK、不做签名基线
                MonitorEngine.AppRisk risk = Prefs.isDeepInstallScan(app)
                        ? MonitorEngine.assessDeep(app, pkg)
                        : MonitorEngine.assess(app, pkg);
                if (risk == null || !risk.risk) return;

                // 威胁响应：悬浮窗提示模式下不自动处置，交给用户决定
                if (ThreatResponse.intercept(app, risk)) return;

                // 处置动作与严格模式完全一致：越过阈值即按用户选择的处置方式执行，
                // 两个模式的唯一差别是阈值（日常 7 / 严格 4）
                int count = MonitorEngine.cut(app, risk);
                String evidence = risk.signature != null
                        ? risk.signature
                        : (risk.blacklisted ? "用户黑名单："
                        : (risk.confirmed ? "确诊：" : "评分过线："))
                        + TextUtils.join("；", risk.reasons);
                Prefs.addLog(app, "【" + (risk.confirmed ? "确诊" : "查杀") + "】新装应用 "
                        + risk.label + "：" + evidence + (count >= 0
                        ? "，已吊销 " + count + " 项危险权限并终止进程"
                        : "，已终止进程（Shizuku 通道不可用，建议手动卸载）"));
                AlertHelper.show(app,
                        risk.confirmed ? "疾风反病毒 · 拦截确诊木马" : "疾风反病毒 · 已查杀高风险应用",
                        "新装应用「" + risk.label + "」" + (risk.confirmed ? "确诊为木马" : "为高风险应用")
                                + "：\n" + evidence
                                + "\n\n已吊销其危险权限、拆除防卸载组件并冻结终止进程"
                                + (count >= 0 ? "（" + count + " 项权限）" : "")
                                + "。误判可回主界面一键解冻；确认是病毒请立即卸载。",
                        risk.pkg);
                LockwareResponder.intervene(app, risk.pkg, risk.label, evidence);
            }
        }).start();
    }
}
