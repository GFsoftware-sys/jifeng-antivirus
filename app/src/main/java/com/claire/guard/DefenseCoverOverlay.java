package com.claire.guard;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * 防御介入覆盖层：检测到确诊病毒/锁机页面时，用本应用自己的
 * TYPE_APPLICATION_OVERLAY 全屏窗口压在病毒页面（悬浮窗锁屏/钓鱼页）之上，
 * 向用户展示拦截信息并阻断对病毒页面的操作。
 *
 * 参考开源防护软件的做法（Ice Box 类设备主人冻结 + 火绒式"拦截覆盖"交互）：
 * 覆盖层显示后立即冻结病毒应用，冻结后的应用无法再绘制新的悬浮窗，
 * 我们的覆盖层（后添加者居上）就能稳定盖住病毒页面。
 * 需要用户授予本应用悬浮窗权限（SetupGuideActivity 有引导）。
 */
public final class DefenseCoverOverlay {

    private static View current;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    /** 用户手动关闭后的静默窗口：避免处置流水线后续的"结果刷新"把刚关掉的覆盖层又弹回来。 */
    private static final long DISMISS_QUIET_MS = 8000;
    private static volatile long lastUserDismissAt;

    private DefenseCoverOverlay() {
    }

    /** 本应用是否已获悬浮窗权限（覆盖层的前提）。 */
    public static boolean canCover(Context c) {
        try {
            return Settings.canDrawOverlays(c);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 显示覆盖层（重复调用替换为最新内容）。
     * 优先走无障碍覆盖层通道（AutoGrantService）：「终末神明Plus」类病毒用
     * TYPE_ACCESSIBILITY_OVERLAY 锁机，层级压在普通悬浮窗层之上，只有同通道覆盖层
     * 才能盖住；未开启无障碍时降级普通悬浮窗层（需悬浮窗权限）。
     */
    public static void show(final Context c, String title, String message) {
        if (isQuietAfterDismiss()) return;
        if (AutoGrantService.isRunning()) {
            AutoGrantService.showDefenseCover(title, message);
            return;
        }
        showAppOverlay(c, title, message);
    }

    /** 普通悬浮窗层覆盖层（TYPE_APPLICATION_OVERLAY）：未开启无障碍时的降级通道，需悬浮窗权限。 */
    public static void showAppOverlay(final Context c, String title, String message) {
        if (!canCover(c) || isQuietAfterDismiss()) return;
        final Context app = c.getApplicationContext();
        MAIN.post(new Runnable() {
            @Override
            public void run() {
                try {
                    WindowManager wm =
                            (WindowManager) app.getSystemService(Context.WINDOW_SERVICE);
                    if (wm == null) return;
                    if (current != null) {
                        try {
                            wm.removeView(current);
                        } catch (Exception ignored) {
                        }
                        current = null;
                    }
                    View v = buildCover(app, title, message);
                    WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                            WindowManager.LayoutParams.MATCH_PARENT,
                            WindowManager.LayoutParams.MATCH_PARENT,
                            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                            android.graphics.PixelFormat.TRANSLUCENT);
                    wm.addView(v, lp);
                    current = v;
                } catch (Exception ignored) {
                    // 个别 ROM 拒绝后台添加窗口时静默降级（Toast/弹窗仍会提示）
                }
            }
        });
    }

    /** 用户手动关闭后 8 秒内不再自动弹回（锁机处置完成后还会刷新一次覆盖层内容）。 */
    private static boolean isQuietAfterDismiss() {
        return android.os.SystemClock.elapsedRealtime() - lastUserDismissAt < DISMISS_QUIET_MS;
    }

    /** 构建覆盖层视图（不自动添加窗口；由调用方按自己的窗口层级 addView）。
     *  白底红按钮疾风风格：标题红色、副标题与说明黑色、底部提示灰色，布局位置不变。 */
    static View buildCover(Context app, String titleText, String messageText) {
        int pad = (int) (app.getResources().getDisplayMetrics().density * 24);

        LinearLayout root = new LinearLayout(app);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundResource(R.drawable.bg_glass_screen);
        root.setPadding(pad * 2, pad * 2, pad * 2, pad * 2);

        TextView head = new TextView(app);
        head.setText("防御介入");
        head.setTextSize(26);
        head.setTypeface(null, Typeface.BOLD);
        head.setTextColor(Color.rgb(0xC6, 0x28, 0x28));
        head.setGravity(Gravity.CENTER);
        head.setPadding(0, pad, 0, pad / 2);
        root.addView(head);

        TextView title = new TextView(app);
        title.setText(titleText);
        title.setTextSize(16);
        title.setTextColor(Color.rgb(0x21, 0x21, 0x21));
        title.setGravity(Gravity.CENTER);
        root.addView(title);

        TextView msg = new TextView(app);
        msg.setText(messageText);
        msg.setTextSize(13);
        msg.setTextColor(Color.rgb(0x42, 0x42, 0x42));
        msg.setGravity(Gravity.CENTER);
        msg.setPadding(0, pad, 0, pad * 2);
        root.addView(msg);

        Button close = new Button(app);
        close.setBackgroundResource(R.drawable.bg_glass_button);
        close.setTextColor(Color.WHITE);
        close.setText("我已知晓，关闭覆盖层");
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hide(app);
            }
        });
        root.addView(close);

        TextView hint = new TextView(app);
        hint.setText("被冻结的应用无法再弹出任何界面；\n回到主界面可一键解冻或前往应用信息卸载。");
        hint.setTextSize(12);
        hint.setTextColor(Color.rgb(0x6E, 0x6E, 0x6E));
        hint.setGravity(Gravity.CENTER);
        hint.setPadding(0, pad / 2, 0, 0);
        root.addView(hint);

        return root;
    }

    /**
     * 紧急介入覆盖层：音量键触发时用无障碍覆盖层显示（与自动触发同一窗口层级，
     * 可压在病毒的无障碍锁机页之上）。带「切断当前应用」操作按钮。
     */
    static View buildEmergencyCover(final Context app, String titleText, String messageText,
                                    final Runnable onCut) {
        int pad = (int) (app.getResources().getDisplayMetrics().density * 24);

        LinearLayout root = new LinearLayout(app);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundResource(R.drawable.bg_glass_screen);
        root.setPadding(pad * 2, pad * 2, pad * 2, pad * 2);

        TextView head = new TextView(app);
        head.setText("紧急介入");
        head.setTextSize(26);
        head.setTypeface(null, Typeface.BOLD);
        head.setTextColor(Color.rgb(0xC6, 0x28, 0x28));
        head.setGravity(Gravity.CENTER);
        head.setPadding(0, pad, 0, pad / 2);
        root.addView(head);

        TextView title = new TextView(app);
        title.setText(titleText);
        title.setTextSize(16);
        title.setTextColor(Color.rgb(0x21, 0x21, 0x21));
        title.setGravity(Gravity.CENTER);
        root.addView(title);

        TextView msg = new TextView(app);
        msg.setText(messageText);
        msg.setTextSize(13);
        msg.setTextColor(Color.rgb(0x42, 0x42, 0x42));
        msg.setGravity(Gravity.CENTER);
        msg.setPadding(0, pad, 0, pad * 2);
        root.addView(msg);

        if (onCut != null) {
            Button cut = new Button(app);
            cut.setBackgroundResource(R.drawable.bg_glass_button);
            cut.setTextColor(Color.WHITE);
            cut.setText("切断当前前台应用");
            cut.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    onCut.run();
                }
            });
            root.addView(cut);
        }

        Button close = new Button(app);
        close.setBackgroundResource(R.drawable.bg_glass_button);
        close.setTextColor(Color.WHITE);
        close.setText("关闭覆盖层");
        LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        closeLp.topMargin = pad / 2;
        close.setLayoutParams(closeLp);
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hide(app);
            }
        });
        root.addView(close);

        TextView hint = new TextView(app);
        hint.setText("本面板与自动拦截使用同一无障碍覆盖层，病毒锁机页无法覆盖它。");
        hint.setTextSize(12);
        hint.setTextColor(Color.rgb(0x6E, 0x6E, 0x6E));
        hint.setGravity(Gravity.CENTER);
        hint.setPadding(0, pad / 2, 0, 0);
        root.addView(hint);

        return root;
    }

    /** 关闭覆盖层（无障碍覆盖层与普通悬浮窗层都关）。 */
    public static void hide(final Context c) {
        lastUserDismissAt = android.os.SystemClock.elapsedRealtime();
        AutoGrantService.hideDefenseCover();
        final Context app = c.getApplicationContext();
        MAIN.post(new Runnable() {
            @Override
            public void run() {
                if (current == null) return;
                try {
                    WindowManager wm = (WindowManager) app.getSystemService(Context.WINDOW_SERVICE);
                    if (wm != null) wm.removeView(current);
                } catch (Exception ignored) {
                }
                current = null;
            }
        });
    }
}
