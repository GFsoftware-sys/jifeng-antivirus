package com.claire.guard;

import android.content.Context;

/**
 * 威胁响应分流：按「检测到威胁时」的设置决定立即冻结还是弹悬浮窗提示。
 */
public final class ThreatResponse {

    private ThreatResponse() {
    }

    /**
     * @return true 表示已由悬浮窗接管，调用方不要再自动处置。
     */
    public static boolean intercept(Context c, MonitorEngine.AppRisk risk) {
        if (c == null || risk == null) return false;
        if (!Prefs.THREAT_PROMPT.equals(Prefs.getThreatAction(c))) return false;
        ThreatPromptWindow.show(c, risk);
        Prefs.addLog(c, "【提示】检测到「" + risk.label + "」（" + risk.pkg
                + "）：已弹出处置窗口，等待用户选择");
        return true;
    }
}
