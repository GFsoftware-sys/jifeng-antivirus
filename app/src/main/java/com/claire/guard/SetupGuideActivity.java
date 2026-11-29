package com.claire.guard;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.rosan.dhizuku.api.Dhizuku;
import com.rosan.dhizuku.api.DhizukuRequestPermissionListener;
import roro.stellar.Stellar;

/**
 * 权限配置引导页：按编号步骤完成疾风的全部配置。
 *  - 内置 Stellar 特权通道随 APK 打包，用「无线调试配对」启动（通知栏输入 6 位配对码），
 *    不再依赖外部 Shizuku 应用；
 *  - Dhizuku 只作为可选的冻结/取证增强，不装也能完成主要防护；
 *  - 无障碍、悬浮窗、忽略电池优化仍需用户在系统设置中逐项确认。
 */
public class SetupGuideActivity extends Activity {

    public static final String DHIZUKU_PACKAGE = "com.rosan.dhizuku";
    public static final String DHIZUKU_URL = "https://github.com/iamr0s/Dhizuku/releases";
    /** Shizuku 应用的包名是 moe.shizuku.privileged.api（rikka.shizuku 只是 API 库的包名，
     *  误用它检测会"装了显示未安装"。 */
    public static final String SHIZUKU_PACKAGE = "moe.shizuku.privileged.api";
    public static final String SHIZUKU_LEGACY_PACKAGE = "rikka.shizuku";
    public static final String SHIZUKU_URL = "https://github.com/RikkaApps/Shizuku/releases";
    private static final int REQ_SHIZUKU = 1101;
    /** 启动无线调试配对前补通知权限。 */
    private static final int REQ_NOTIFICATION = 1102;

    public static boolean isInstalled(Context c, String pkg) {
        try {
            c.getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** 内置 Stellar 特权服务已随 APK 打包，始终“已安装”。 */
    public static boolean shizukuInstalled(Context c) {
        return true;
    }

    /** 内置 Stellar 服务是否正在运行（starter 已启动、binder 可用）。 */
    public static boolean shizukuRunning() {
        try {
            return Stellar.INSTANCE.pingBinder();
        } catch (Throwable e) {
            return false;
        }
    }

    /** Dhizuku 已安装且已授权本应用（冻结/吊销权限可用）。 */
    public static boolean dhizukuReady(Context c) {
        return isInstalled(c, DHIZUKU_PACKAGE) && MonitorEngine.isDhizukuReady(c);
    }

    /** 内置 Stellar 已启动且已授权本应用。 */
    public static boolean shizukuReady(Context c) {
        try {
            return Stellar.INSTANCE.pingBinder()
                    && Stellar.INSTANCE.checkSelfPermission("stellar");
        } catch (Throwable e) {
            return false;
        }
    }
    /** 疾风的无障碍服务是否已开启（锁机病毒防护覆盖窗检测依赖它）。 */
    private boolean accessibilityEnabled() {
        try {
            int master = android.provider.Settings.Secure.getInt(getContentResolver(),
                    android.provider.Settings.Secure.ACCESSIBILITY_ENABLED, 0);
            if (master != 1) return false;
            String enabled = android.provider.Settings.Secure.getString(
                    getContentResolver(),
                    android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (enabled == null) return false;
            for (String item : enabled.split(":")) {
                if (item.toLowerCase().contains(getPackageName())) return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /** 本应用是否已获悬浮窗权限（防御介入覆盖层的前提）。 */
    private boolean overlayGranted() {
        try {
            return android.provider.Settings.canDrawOverlays(this);
        } catch (Exception e) {
            return false;
        }
    }

    /** 是否已在系统电池优化白名单（防护服务后台常驻、不被省电策略冻结的前提）。 */
    private boolean batteryIgnored() {
        try {
            android.os.PowerManager pm = (android.os.PowerManager)
                    getSystemService(Context.POWER_SERVICE);
            return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        } catch (Exception e) {
            return false;
        }
    }

    /** 是否需要进入引导页（Dhizuku 未安装）。授权状态不阻塞主界面，页面内可直接申请。 */
    public static boolean needed(Context c) {
        return !Prefs.isGuideShown(c);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildGuideUi());
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private View buildGuideUi() {
        final int pad = dp(20);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(0xFFF7F7F8);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        root.addView(scroll);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(pad, dp(32), pad, dp(140));
        scroll.addView(content);

        LinearLayout brandRow = new LinearLayout(this);
        brandRow.setOrientation(LinearLayout.HORIZONTAL);
        brandRow.setGravity(android.view.Gravity.CENTER_VERTICAL);
        android.widget.ImageView appIcon = new android.widget.ImageView(this);
        appIcon.setImageResource(R.mipmap.ic_launcher_round);
        brandRow.addView(appIcon, new LinearLayout.LayoutParams(dp(40), dp(40)));
        TextView brand = text("疾风反病毒", 14, 0xFFC62828);
        brand.setTypeface(null, Typeface.BOLD);
        brand.setLetterSpacing(0.08f);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        blp.leftMargin = dp(10);
        brandRow.addView(brand, blp);
        content.addView(brandRow);

        TextView title = text("开始使用疾风", 30, 0xFF111111);
        title.setTypeface(null, Typeface.BOLD);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        tlp.topMargin = dp(22);
        content.addView(title, tlp);

        TextView sub = text("完成以下授权，防护才能生效。未完成的可以稍后在权限中心补齐。",
                14, 0xFF7A7A7A);
        sub.setLineSpacing(dp(5), 1f);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        slp.topMargin = dp(10);
        content.addView(sub, slp);

        content.addView(privStepCard());
        content.addView(a11yStepCard(accessibilityEnabled(), overlayGranted(), batteryIgnored()));

        View similar = similarAppsCard();
        if (similar != null) {
            content.addView(similar);
        }
        if (DeviceCompat.isHyperOs()) {
            content.addView(hyperOsCard());
        }

        TextView hint = text("完成后会自动把已安装的微信、输入法等常用应用加入白名单。",
                12, 0xFF9A9A9A);
        hint.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        hlp.topMargin = dp(18);
        content.addView(hint, hlp);

        LinearLayout bottom = new LinearLayout(this);
        bottom.setOrientation(LinearLayout.VERTICAL);
        bottom.setBackgroundColor(0xFFFFFFFF);
        bottom.setPadding(pad, dp(12), pad, dp(14));
        bottom.setElevation(dp(10));
        FrameLayout.LayoutParams botLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT);
        botLp.gravity = android.view.Gravity.BOTTOM;
        bottom.setLayoutParams(botLp);

        Button primary = new Button(this);
        primary.setText("开始使用");
        primary.setAllCaps(false);
        primary.setTextSize(16);
        primary.setTextColor(0xFFFFFFFF);
        primary.setTypeface(null, Typeface.BOLD);
        primary.setBackgroundResource(R.drawable.bg_guide_primary);
        primary.setMinHeight(0);
        primary.setMinimumHeight(0);
        primary.setStateListAnimator(null);
        primary.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                DefaultWhitelist.applyIfNeeded(SetupGuideActivity.this);
                Prefs.markGuideShown(SetupGuideActivity.this);
                finish();
            }
        });
        bottom.addView(primary, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52)));

        TextView later = text("稍后设置", 14, 0xFF8A8A8A);
        later.setGravity(android.view.Gravity.CENTER);
        later.setPadding(0, dp(12), 0, dp(2));
        later.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                DefaultWhitelist.applyIfNeeded(SetupGuideActivity.this);
                Prefs.markGuideShown(SetupGuideActivity.this);
                finish();
            }
        });
        bottom.addView(later, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));

        root.addView(bottom);
        return root;
    }

    private View privStepCard() {
        boolean running = shizukuRunning();
        boolean ready = shizukuReady(this);
        View card = stepCard("01", "内置特权服务",
                "通过无线调试配对启动内置 Stellar 服务；模拟器可用本机 ADB 5555。",
                running && ready,
                !running ? "无线调试配对" : (!ready ? "请求特权授权" : null),
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        if (!shizukuRunning()) {
                            requestPair();
                        } else {
                            requestShizukuPermission();
                        }
                    }
                });
        if (card instanceof LinearLayout) {
            LinearLayout box = (LinearLayout) card;
            box.addView(stateRow("服务运行", running));
            box.addView(stateRow("特权已授权疾风", ready));
            if (!running) {
                addTextAction(box, "备用：复制 ADB 启动命令", new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        copyAdbCommand();
                    }
                });
            }
        }
        return card;
    }

    private View doStepCard() {
        boolean done = DhizukuGuard.isSelfDeviceOwner(this);
        boolean blocked = ShieldAdminReceiver.isUninstallBlocked(this);
        View card = stepCard("03", "设备所有者",
                "通过扩展模式插件申请设备所有者，激活后自动接管卸载封锁；"
                        + "冻结、断权、强删统一走内置 DO。",
                done,
                done ? null : "通过插件申请设备所有者",
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        requestDeviceOwnerFromGuide();
                    }
                });
        if (card instanceof LinearLayout) {
            LinearLayout box = (LinearLayout) card;
            box.addView(stateRow("设备所有者", done));
            box.addView(stateRow("卸载封锁", done && blocked));
        }
        return card;
    }

    private View stateRow(String name, boolean ok) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(android.view.Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(10), 0, 0);
        TextView label = text(name, 14, 0xFF333333);
        row.addView(label, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(chip(ok ? "已就绪" : "未完成", ok));
        return row;
    }

    /** 通过 AxManager 插件申请设备所有者；成功后立即接管卸载封锁（原设备管理员能力）。 */
    private void requestDeviceOwnerFromGuide() {
        if (DhizukuGuard.isSelfDeviceOwner(this)) {
            Toast.makeText(this, "疾风已经是设备所有者", Toast.LENGTH_SHORT).show();
            refresh();
            return;
        }
        if (!AxeronBridge.isPluginActive(this)) {
            Toast.makeText(this, "请先在主界面开启扩展模式并装好 AxManager 插件",
                    Toast.LENGTH_LONG).show();
            return;
        }
        Toast.makeText(this, "正在通过插件申请设备所有者…", Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String result = AxeronBridge.requestDeviceOwner(SetupGuideActivity.this);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        boolean claimed = result.startsWith("OK");
                        boolean ok = claimed && DhizukuGuard.isSelfDeviceOwner(SetupGuideActivity.this);
                        if (ok) {
                            ShieldAdminReceiver.setUninstallBlocked(SetupGuideActivity.this, true);
                        }
                        boolean blocked = ShieldAdminReceiver.isUninstallBlocked(SetupGuideActivity.this);
                        new android.app.AlertDialog.Builder(SetupGuideActivity.this)
                                .setTitle(ok
                                        ? (blocked ? "设备所有者已激活，卸载已封锁"
                                        : "设备所有者已激活，防卸载未生效")
                                        : "申请失败")
                                .setMessage(ok
                                        ? "疾风现在是设备所有者（已通过系统确认）。\n\n"
                                        + (blocked
                                        ? "pm uninstall / pm disable-user / dpm remove-active-admin 均会被系统拒绝。"
                                        : "当前 ROM 拒绝 setUninstallBlocked，卸载前仍需手动停用管理员。")
                                        + "\n\n冻结、隐藏、断权、强删会自动走内置设备所有者通道。"
                                        : (claimed
                                        ? "插件返回成功，但系统未确认疾风是设备所有者。\n"
                                        + "请检查是否已有其他设备所有者，或设备是否登录了账号。"
                                        : result + "\n\n"
                                        + "请确认扩展模式已开启、AxManager 插件已安装并运行。"))
                                .setPositiveButton("好", null)
                                .show();
                        refresh();
                    }
                });
            }
        }).start();
    }

    private int dp(int v) {
        return (int) (getResources().getDisplayMetrics().density * v + 0.5f);
    }

    private TextView text(String value, float size, int color) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        return t;
    }

    private TextView chip(String value, boolean ok) {
        TextView t = text(value, 11, ok ? 0xFF2E7D32 : 0xFFC62828);
        t.setBackgroundResource(ok ? R.drawable.bg_guide_chip_ok : R.drawable.bg_guide_chip_warn);
        t.setPadding(dp(9), dp(4), dp(9), dp(4));
        return t;
    }

    private View stepCard(String index, String title, String desc, boolean done,
                          String actionLabel, View.OnClickListener action) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_guide_card);
        card.setPadding(dp(18), dp(18), dp(18), dp(18));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.topMargin = dp(12);
        card.setLayoutParams(clp);

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(android.view.Gravity.CENTER_VERTICAL);
        TextView idx = text(index, 12, 0xFFC62828);
        idx.setTypeface(null, Typeface.BOLD);
        idx.setGravity(android.view.Gravity.CENTER);
        idx.setBackgroundResource(R.drawable.bg_guide_index);
        head.addView(idx, new LinearLayout.LayoutParams(dp(34), dp(34)));

        TextView name = text(title, 17, 0xFF111111);
        name.setTypeface(null, Typeface.BOLD);
        LinearLayout.LayoutParams nlp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        nlp.leftMargin = dp(12);
        head.addView(name, nlp);
        head.addView(chip(done ? "已完成" : "待配置", done));
        card.addView(head);

        TextView body = text(desc, 13, 0xFF7A7A7A);
        body.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        dlp.topMargin = dp(10);
        card.addView(body, dlp);

        if (actionLabel != null && action != null) {
            Button btn = new Button(this);
            btn.setText(actionLabel);
            btn.setAllCaps(false);
            btn.setTextSize(14);
            btn.setTypeface(null, Typeface.BOLD);
            btn.setTextColor(0xFFC62828);
            btn.setBackgroundResource(R.drawable.bg_guide_secondary);
            btn.setMinHeight(0);
            btn.setMinimumHeight(0);
            btn.setStateListAnimator(null);
            btn.setOnClickListener(action);
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, dp(46));
            blp.topMargin = dp(14);
            card.addView(btn, blp);
        }
        return card;
    }

    private void addTextAction(View card, String label, View.OnClickListener listener) {
        if (!(card instanceof LinearLayout)) return;
        TextView action = text(label, 13, 0xFFD32F2F);
        action.setTypeface(null, Typeface.BOLD);
        action.setPadding(0, dp(12), 0, 0);
        action.setOnClickListener(listener);
        ((LinearLayout) card).addView(action);
    }

    private View a11yStepCard(boolean a11y, boolean overlay, boolean battery) {
        boolean done = a11y && overlay && battery;
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_guide_card);
        card.setPadding(dp(18), dp(18), dp(18), dp(8));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.topMargin = dp(12);
        card.setLayoutParams(clp);

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(android.view.Gravity.CENTER_VERTICAL);
        TextView idx = text("02", 12, 0xFFC62828);
        idx.setTypeface(null, Typeface.BOLD);
        idx.setGravity(android.view.Gravity.CENTER);
        idx.setBackgroundResource(R.drawable.bg_guide_index);
        head.addView(idx, new LinearLayout.LayoutParams(dp(34), dp(34)));
        TextView name = text("无障碍与后台", 17, 0xFF111111);
        name.setTypeface(null, Typeface.BOLD);
        LinearLayout.LayoutParams nlp = new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        nlp.leftMargin = dp(12);
        head.addView(name, nlp);
        head.addView(chip(done ? "已完成" : "待配置", done));
        card.addView(head);

        TextView body = text("无障碍用于识别锁机界面；悬浮窗用于紧急介入；电池白名单让服务不被系统冻结。",
                13, 0xFF7A7A7A);
        body.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        dlp.topMargin = dp(10);
        card.addView(body, dlp);

        card.addView(subRow("无障碍服务", a11y, "去开启", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent(
                            android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS));
                } catch (ActivityNotFoundException e) {
                    Toast.makeText(SetupGuideActivity.this,
                            "无法打开无障碍设置", Toast.LENGTH_SHORT).show();
                }
            }
        }));
        card.addView(subRow("悬浮窗权限", overlay, "去授权", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent(
                            android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                            Uri.parse("package:" + getPackageName())));
                } catch (ActivityNotFoundException e) {
                    Toast.makeText(SetupGuideActivity.this,
                            "无法打开悬浮窗设置", Toast.LENGTH_SHORT).show();
                }
            }
        }));
        card.addView(subRow("忽略电池优化", battery, "去设置", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent(
                            android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                            Uri.parse("package:" + getPackageName())));
                } catch (ActivityNotFoundException e) {
                    try {
                        startActivity(new Intent(
                                android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                    } catch (ActivityNotFoundException e2) {
                        Toast.makeText(SetupGuideActivity.this,
                                "无法打开电池优化设置", Toast.LENGTH_SHORT).show();
                    }
                }
            }
        }));
        return card;
    }

    private View subRow(String name, boolean ok, String actionText, View.OnClickListener listener) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(android.view.Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(10), 0, dp(4));

        TextView label = text(name, 14, 0xFF333333);
        row.addView(label, new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(chip(ok ? "已开启" : "未开启", ok));
        if (!ok) {
            TextView action = text(actionText, 13, 0xFFD32F2F);
            action.setTypeface(null, Typeface.BOLD);
            action.setPadding(dp(12), 0, 0, 0);
            action.setOnClickListener(listener);
            row.addView(action);
        }
        return row;
    }

    /** 检测到名单中的同类安全软件时显示；未检测到则整块隐藏。 */
    private View similarAppsCard() {
        java.util.List<SimilarApps.App> apps = SimilarApps.findInstalled(this);
        if (apps.isEmpty()) return null;

        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_guide_card);
        card.setPadding(dp(18), dp(18), dp(18), dp(10));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.topMargin = dp(12);
        card.setLayoutParams(clp);

        TextView title = text("检测到同类安全软件", 15, 0xFFC62828);
        title.setTypeface(null, Typeface.BOLD);
        card.addView(title);

        TextView body = text("同时运行多个安全软件会互相拦截、争夺无障碍与设备管理员，"
                + "可能导致疾风防护失效。请卸载以下应用后再继续。", 13, 0xFF7A7A7A);
        body.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        blp.topMargin = dp(8);
        card.addView(body, blp);

        for (final SimilarApps.App app : apps) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(android.view.Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(12), 0, dp(4));

            LinearLayout names = new LinearLayout(this);
            names.setOrientation(LinearLayout.VERTICAL);
            TextView label = text(app.label, 14, 0xFF333333);
            label.setTypeface(null, Typeface.BOLD);
            names.addView(label);
            TextView pkg = text(app.pkg, 11, 0xFF9A9A9A);
            names.addView(pkg);
            row.addView(names, new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

            TextView remove = text("卸载", 13, 0xFFD32F2F);
            remove.setTypeface(null, Typeface.BOLD);
            remove.setPadding(dp(12), dp(6), dp(2), dp(6));
            remove.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    uninstallPackage(app.pkg);
                }
            });
            row.addView(remove);
            card.addView(row);
        }
        return card;
    }

    private void uninstallPackage(String pkg) {
        try {
            startActivity(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg)));
        } catch (Throwable e) {
            try {
                startActivity(new Intent(
                        android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:" + pkg)));
            } catch (Throwable ignored) {
            }
        }
    }

    private View hyperOsCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackgroundResource(R.drawable.bg_guide_card);
        card.setPadding(dp(18), dp(18), dp(18), dp(18));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.topMargin = dp(12);
        card.setLayoutParams(clp);

        TextView title = text("澎湃 OS 用户请注意", 15, 0xFFC62828);
        title.setTypeface(null, Typeface.BOLD);
        card.addView(title);

        TextView body = text("系统可能为了省电关闭无障碍服务。请允许疾风自启动、"
                + "把电池策略设为「无限制」，并在最近任务里锁定疾风。", 13, 0xFF7A7A7A);
        body.setLineSpacing(dp(4), 1f);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        blp.topMargin = dp(8);
        card.addView(body, blp);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        alp.topMargin = dp(12);
        TextView auto = text("自启动管理", 13, 0xFFC62828);
        auto.setTypeface(null, Typeface.BOLD);
        auto.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openAutoStart();
            }
        });
        actions.addView(auto);
        TextView details = text("应用详情", 13, 0xFFC62828);
        details.setTypeface(null, Typeface.BOLD);
        details.setPadding(dp(18), 0, 0, 0);
        details.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openAppDetails();
            }
        });
        actions.addView(details);
        card.addView(actions, alp);
        return card;
    }

    private void requestPair() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(
                Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},
                    REQ_NOTIFICATION);
            return;
        }
        StellarWirelessSetup.showPairDialog(this);
    }

    private void copyAdbCommand() {
        String starter = getApplicationInfo().nativeLibraryDir + "/libstellar.so";
        String cmd = "adb shell " + starter + " --apk=" + getApplicationInfo().sourceDir;
        try {
            android.content.ClipboardManager cm = (android.content.ClipboardManager)
                    getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(android.content.ClipData.newPlainText(
                        "内置 Stellar starter", cmd));
            }
            Toast.makeText(this, "已复制，连接 ADB 执行一次即可：\n" + cmd,
                    Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, cmd, Toast.LENGTH_LONG).show();
        }
    }

    private void openAutoStart() {
        try {
            Intent i = new Intent();
            i.setComponent(new android.content.ComponentName("com.miui.securitycenter",
                    "com.miui.permcenter.autostart.AutoStartManagementActivity"));
            startActivity(i);
        } catch (Throwable e) {
            openAppDetails();
        }
    }

    private void openAppDetails() {
        try {
            startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + getPackageName())));
        } catch (Throwable ignored) {
        }
    }

    /** 拉起 Dhizuku 应用内的授权申请页，在 Dhizuku 里给疾风授权；结果回来刷新状态行。 */
    private void requestDhizukuPermission() {
        boolean alive;
        try {
            alive = Dhizuku.init(this);
        } catch (Exception e) {
            alive = false;
        }
        if (!alive) {
            // 未安装/未激活：Dhizuku 应用的授权页打不开
            Toast.makeText(this, "未检测到已激活的 Dhizuku，请先安装激活 Dhizuku", Toast.LENGTH_LONG).show();
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(DHIZUKU_URL)));
            } catch (ActivityNotFoundException e) {
                Toast.makeText(this, "无法打开下载页面", Toast.LENGTH_SHORT).show();
            }
            return;
        }
        Dhizuku.requestPermission(new DhizukuRequestPermissionListener() {
            @Override
            public void onRequestPermission(final int grantResult) {
                // 回调来自 Dhizuku 的 Binder 线程：必须切回主线程再重绘界面/弹 Toast，
                // 否则 setContentView 会抛 CalledFromWrongThreadException（表现为点同意后白屏）。
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) return;
                        refresh();
                        Toast.makeText(SetupGuideActivity.this,
                                grantResult == android.content.pm.PackageManager.PERMISSION_GRANTED
                                        ? "Dhizuku 授权成功，疾风已可冻结/吊销应用权限"
                                        : "Dhizuku 授权被拒绝",
                                Toast.LENGTH_LONG).show();
                    }
                });
            }
        });
    }

    /** 请求内置 Stellar 特权授权（服务端已启动时由 Stellar 管理器弹授权页）。 */
    private void requestShizukuPermission() {
        if (!shizukuRunning()) {
            Toast.makeText(this, "内置特权服务未运行：请先执行 starter 命令启动服务",
                    Toast.LENGTH_LONG).show();
            return;
        }
        try {
            Stellar.INSTANCE.requestPermission("stellar", REQ_SHIZUKU);
        } catch (Exception e) {
            Toast.makeText(this, "发起内置特权授权失败：" + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        boolean granted = grantResults != null && grantResults.length > 0
                && grantResults[0] == android.content.pm.PackageManager.PERMISSION_GRANTED;
        if (requestCode == REQ_NOTIFICATION) {
            if (granted) {
                StellarWirelessSetup.showPairDialog(this);
            } else {
                Toast.makeText(this, "未授予通知权限，无法在通知栏输入配对码",
                        Toast.LENGTH_LONG).show();
            }
            return;
        }
        if (requestCode != REQ_SHIZUKU) return;
        refresh();
        Toast.makeText(this,
                granted ? "内置特权授权成功（shell 通道已就绪）" : "内置特权授权被拒绝",
                Toast.LENGTH_LONG).show();
    }

    private TextView statusLine(String name, boolean ok) {
        TextView t = new TextView(this);
        t.setText((ok ? "✔ " : "✘ ") + name + (ok ? "：已就绪" : "：未就绪"));
        t.setTextSize(15);
        t.setTypeface(ok ? Typeface.DEFAULT : Typeface.DEFAULT_BOLD);
        t.setTextColor(ok
                ? getResources().getColor(R.color.status_on, getTheme())
                : 0xFFFF8A80);
        t.setPadding(0, 8, 0, 8);
        return t;
    }

    private void refresh() {
        // 从授权页/下载页返回时重建状态行：简单起见直接重绘。
        // 任何构建异常都降级成提示页，避免用户看到一片白屏。
        try {
            setContentView(buildGuideUi());
            } catch (Throwable t) {
            Prefs.addLog(this, "权限页刷新异常：" + t);
            ScrollView s = new ScrollView(this);
            TextView tv = new TextView(this);
            tv.setText("权限页刷新异常：" + t + "\n\n请按返回键退出后重新进入。");
            int pad = (int) (getResources().getDisplayMetrics().density * 16);
            tv.setPadding(pad, pad, pad, pad);
            s.addView(tv);
            setContentView(s);
        }
    }

    private void open(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "无法打开下载页面", Toast.LENGTH_SHORT).show();
        }
    }

    /** 直接打开已安装应用的主界面，返回是否成功。 */
    private boolean openApp(String pkg) {
        try {
            Intent i = getPackageManager().getLaunchIntentForPackage(pkg);
            if (i == null) return false;
            startActivity(i);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}