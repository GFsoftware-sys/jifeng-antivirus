package com.claire.guard;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 本地轻量风险模型（ML 骨架）。
 *
 * 当前版本是固定权重的逻辑回归占位实现：不依赖任何推理框架，不接入
 * ApkAnalyzer 的 Risk Score，也不改变任何处置决策；后续可以用训练好的
 * 权重文件替换 {@link #predict(Features)} 中的线性部分。
 *
 * 输入特征来自 APK 静态分析（规则分、混淆分、权限能力组合、签名可信度），
 * 输出 0~100 的风险值与人类可读的贡献项。
 */
public final class LocalRiskModel {

    private static final double BIAS = -4.2;
    private static final double W_RULE = 0.35;
    private static final double W_OBF = 0.02;
    private static final double W_SHIZUKU = 1.2;
    private static final double W_ACCESSIBILITY = 0.8;
    private static final double W_OVERLAY = 0.6;
    private static final double W_ADMIN = 0.7;
    private static final double W_UNKNOWN_SIGNER = 0.3;

    private LocalRiskModel() {
    }

    public static final class Features {
        public int ruleScore;
        public int obfuscationScore;
        public boolean hasShizuku;
        public boolean hasAccessibility;
        public boolean hasOverlay;
        public boolean hasAdmin;
        public boolean unknownSigner;
    }

    public static final class Prediction {
        public final double risk;
        public final String label;
        public final List<String> contributions = new ArrayList<>();

        Prediction(double risk, String label) {
            this.risk = risk;
            this.label = label;
        }
    }

    public static Prediction predict(Features f) {
        if (f == null) f = new Features();
        double z = BIAS
                + W_RULE * clamp(f.ruleScore, 0, 20)
                + W_OBF * clamp(f.obfuscationScore, 0, 100)
                + (f.hasShizuku ? W_SHIZUKU : 0)
                + (f.hasAccessibility ? W_ACCESSIBILITY : 0)
                + (f.hasOverlay ? W_OVERLAY : 0)
                + (f.hasAdmin ? W_ADMIN : 0)
                + (f.unknownSigner ? W_UNKNOWN_SIGNER : 0);
        double risk = (1.0 / (1.0 + Math.exp(-z))) * 100.0;
        risk = Math.max(0, Math.min(100, risk));

        String label;
        if (risk >= 70) label = "模型判断：高风险";
        else if (risk >= 40) label = "模型判断：可疑";
        else label = "模型判断：低风险";

        Prediction p = new Prediction(risk, label);
        p.contributions.add(String.format(Locale.US, "规则分 %d → +%.2f", f.ruleScore,
                W_RULE * clamp(f.ruleScore, 0, 20)));
        p.contributions.add(String.format(Locale.US, "混淆分 %d → +%.2f", f.obfuscationScore,
                W_OBF * clamp(f.obfuscationScore, 0, 100)));
        if (f.hasShizuku) p.contributions.add(String.format(Locale.US, "Shizuku 能力 → +%.2f", W_SHIZUKU));
        if (f.hasAccessibility) p.contributions.add(String.format(Locale.US, "无障碍能力 → +%.2f", W_ACCESSIBILITY));
        if (f.hasOverlay) p.contributions.add(String.format(Locale.US, "悬浮窗能力 → +%.2f", W_OVERLAY));
        if (f.hasAdmin) p.contributions.add(String.format(Locale.US, "设备管理员 → +%.2f", W_ADMIN));
        if (f.unknownSigner) p.contributions.add(String.format(Locale.US, "未知签名 → +%.2f", W_UNKNOWN_SIGNER));
        return p;
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }
}
