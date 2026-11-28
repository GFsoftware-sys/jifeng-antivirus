package com.claire.guard;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * 威胁处置悬浮窗：独立窗口（不是无障碍覆盖层）。
 *
 * <p>「检测到威胁时」选择「悬浮窗提示用户」后，自动检测命中不再直接冻结，
 * 而是弹出本窗口让用户决定：立即冻结，或忽略（放行并记录）。</p>
 */
public final class ThreatPromptWindow {

    private static final int WIDTH_DP = 320;
    private static WindowManager.LayoutParams params;
    private static View rootView;
    private static WindowManager wm;
    private static android.os.Handler handler;

    private ThreatPromptWindow() {
    }

    public static void show(final Context c, final MonitorEngine.AppRisk risk) {
        if (c == null || risk == null) return;
        final Context app = c.getApplicationContext();
        // 统一回主线程：窗口只能由主线程 addView/removeView
        new android.os.Handler(android.os.Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                showOnMain(app, risk);
            }
        });
    }

    private static void showOnMain(final Context app, final MonitorEngine.AppRisk risk) {
        dismiss();
        try {
            wm = (WindowManager) app.getSystemService(Context.WINDOW_SERVICE);
            if (wm == null) return;
            handler = new android.os.Handler(android.os.Looper.getMainLooper());

            int pad = dp(app, 18);
            LinearLayout root = new LinearLayout(app);
            root.setOrientation(LinearLayout.VERTICAL);
            root.setPadding(pad, pad, pad, dp(app, 14));
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(Color.WHITE);
            bg.setCornerRadius(dp(app, 24));
            bg.setStroke(dp(app, 1), 0x14000000);
            root.setBackground(bg);
            root.setElevation(dp(app, 12));

            TextView title = new TextView(app);
            title.setText("检测到威胁");
            title.setTextColor(0xFFC62828);
            title.setTextSize(18);
            title.setTypeface(Typeface.DEFAULT_BOLD);
            root.addView(title);

            TextView name = new TextView(app);
            name.setText(risk.label + "（" + risk.pkg + "）");
            name.setTextColor(0xFF212121);
            name.setTextSize(14);
            name.setPadding(0, dp(app, 8), 0, 0);
            root.addView(name);

            TextView reason = new TextView(app);
            reason.setText(risk.confirmed ? "确诊组合：" + risk.reasons : "评分 " + risk.score + "：" + risk.reasons);
            reason.setTextColor(0xFF6E6E6E);
            reason.setTextSize(12);
            reason.setPadding(0, dp(app, 4), 0, 0);
            root.addView(reason);

            TextView hint = new TextView(app);
            hint.setText("忽略后本次放行，并记入防护日志");
            hint.setTextColor(0xFF8A8A8A);
            hint.setTextSize(11);
            hint.setPadding(0, dp(app, 8), 0, 0);
            root.addView(hint);

            LinearLayout row = new LinearLayout(app);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setPadding(0, dp(app, 14), 0, 0);

            Button ignore = new Button(app);
            ignore.setText("忽略");
            ignore.setTextColor(0xFFC62828);
            ignore.setTextSize(14);
            GradientDrawable ignoreBg = new GradientDrawable();
            ignoreBg.setColor(0xFFF5F6F8);
            ignoreBg.setCornerRadius(dp(app, 16));
            ignore.setBackground(ignoreBg);
            LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0,
                    dp(app, 46), 1f);
            lp1.rightMargin = dp(app, 8);
            ignore.setLayoutParams(lp1);
            ignore.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    Prefs.addLog(app, "【提示】用户忽略「" + risk.label + "」（" + risk.pkg + "）");
                    dismiss();
                }
            });
            row.addView(ignore);

            Button freeze = new Button(app);
            freeze.setText("立即冻结");
            freeze.setTextColor(Color.WHITE);
            freeze.setTextSize(14);
            GradientDrawable freezeBg = new GradientDrawable();
            freezeBg.setColor(0xFFE53935);
            freezeBg.setCornerRadius(dp(app, 16));
            freeze.setBackground(freezeBg);
            LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0,
                    dp(app, 46), 1f);
            lp2.leftMargin = dp(app, 8);
            freeze.setLayoutParams(lp2);
            freeze.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    dismiss();
                    Prefs.addLog(app, "【提示】用户确认冻结「" + risk.label + "」（" + risk.pkg + "）");
                    new Thread(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                MonitorEngine.cut(app, risk);
                            } catch (Throwable ignored) {
                            }
                        }
                    }, "threat-freeze").start();
                }
            });
            row.addView(freeze);
            root.addView(row);

            rootView = root;
            params = new WindowManager.LayoutParams(
                    dp(app, WIDTH_DP),
                    WindowManager.LayoutParams.WRAP_CONTENT,
                    android.os.Build.VERSION.SDK_INT >= 26
                            ? WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
                            : WindowManager.LayoutParams.TYPE_PHONE,
                    WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL
                            | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    android.graphics.PixelFormat.TRANSLUCENT);
            params.gravity = Gravity.TOP | Gravity.CENTER_HORIZONTAL;
            params.y = dp(app, 120);
            wm.addView(root, params);

            // 15 秒无操作自动收起，视为忽略
            handler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (rootView != null) {
                        Prefs.addLog(app, "【提示】超时未处理「" + risk.label + "」，本窗口已收起");
                    }
                    dismiss();
                }
            }, 15000);
        } catch (Throwable ignored) {
        }
    }

    public static void dismiss() {
        try {
            if (rootView != null && wm != null) {
                wm.removeView(rootView);
            }
        } catch (Throwable ignored) {
        }
        rootView = null;
        params = null;
    }

    private static int dp(Context c, int v) {
        return (int) (c.getResources().getDisplayMetrics().density * v);
    }
}
