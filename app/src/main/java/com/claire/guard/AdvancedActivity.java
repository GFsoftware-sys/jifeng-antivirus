package com.claire.guard;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

/**
 * 高级设置：把"日常/严格"之外的细粒度控制集中到一页。
 *  - 自定义防护模式：逐项决定哪些防护功能开启（写入同一套 Prefs，与防护设置页联动）；
 *  - 白名单加减、黑名单加减：进入现有名单管理页（均支持从已安装应用中添加/移除）。
 */
public class AdvancedActivity extends Activity {

    private TextView whitelistCount;
    private TextView blacklistCount;
    private TextView masterHint;
    private TextView dhizukuProtectStatus;
    private TextView permissionSummary;
    private ScrollView scrollView;
    private View featureSection;
    private View adminSection;
    private View listSection;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private View buildUi() {
        int pad = (int) (getResources().getDisplayMetrics().density * 16);

        ScrollView scroll = new ScrollView(this);
        scrollView = scroll;
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);

        TextView title = new TextView(this);
        title.setText("高级设置");
        title.setTextSize(20);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(0xFFC62828);
        root.addView(title);

        masterHint = new TextView(this);
        masterHint.setTextSize(12);
        masterHint.setTextColor(0xFF6E6E6E);
        masterHint.setPadding(0, 6, 0, 0);
        root.addView(masterHint);

        // 顶部快捷入口：不用一路滑到底，点一下就跳到对应区块
        android.widget.HorizontalScrollView quickScroll = new android.widget.HorizontalScrollView(this);
        quickScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout quick = new LinearLayout(this);
        quick.setOrientation(LinearLayout.HORIZONTAL);
        quick.setPadding(0, dp(10), 0, 0);
        quickScroll.addView(quick);
        root.addView(quickScroll);
        quick.addView(quickLink("权限中心", new Runnable() {
            @Override
            public void run() {
                startActivity(new Intent(AdvancedActivity.this, PermissionCenterActivity.class));
            }
        }));
        quick.addView(quickLink("防护开关", new Runnable() {
            @Override
            public void run() {
                scrollTo(featureSection);
            }
        }));
        quick.addView(quickLink("自动保护", new Runnable() {
            @Override
            public void run() {
                scrollTo(adminSection);
            }
        }));
        quick.addView(quickLink("名单", new Runnable() {
            @Override
            public void run() {
                scrollTo(listSection);
            }
        }));

        root.addView(permissionCenterRow());

        // ---------- 自定义防护模式 ----------
        featureSection = section("自定义防护模式");
        root.addView(featureSection);
        root.addView(note("逐项决定开启哪些防护功能，立即生效（实时防护总开关关闭时均不生效）。"));

        root.addView(featureRow("启发式引擎", "基于特征与行为规则识别未知威胁",
                Prefs.isHeuristic(this), new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton v, boolean on) {
                        Prefs.setHeuristic(AdvancedActivity.this, on);
                        toast(on, "启发式引擎");
                    }
                }));

        root.addView(featureRow("行为与权限监控", "监控可疑动作与权限获取，发现滥用立即处置",
                Prefs.isMonitor(this), new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton v, boolean on) {
                        Prefs.setMonitor(AdvancedActivity.this, on);
                        toast(on, "行为与权限监控");
                    }
                }));

        root.addView(featureRow("锁机病毒防护", "真 OCR 话术 + 全屏覆盖窗双检测",
                Prefs.isOcr(this), new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton v, boolean on) {
                        Prefs.setOcr(AdvancedActivity.this, on);
                        if (on && !OcrCaptureService.isRunning()) {
                            startActivity(new Intent(AdvancedActivity.this, OcrConsentActivity.class));
                        } else if (!on) {
                            stopService(new Intent(AdvancedActivity.this, OcrCaptureService.class));
                        }
                        toast(on, "锁机病毒防护");
                    }
                }));

        root.addView(featureRow("壁纸防护", "回滚被替换的恐吓壁纸并冻结责任人",
                Prefs.isWallpaperGuard(this), new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton v, boolean on) {
                        Prefs.setWallpaperGuard(AdvancedActivity.this, on);
                        if (on) WallpaperGuard.protectCurrent(AdvancedActivity.this);
                        toast(on, "壁纸防护");
                    }
                }));

        root.addView(featureRow("文件反加密", "共享目录蜜罐 + 实时监听，批量加密即溯源冻结（需在权限中心授予所有文件访问）",
                Prefs.isFileGuard(this), new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton v, boolean on) {
                        Prefs.setFileGuard(AdvancedActivity.this, on);
                        if (on) {
                            FileGuard.start(AdvancedActivity.this);
                            FileGuard.deployNow(AdvancedActivity.this);
                        } else {
                            FileGuard.removeHoneypots(AdvancedActivity.this);
                        }
                        toast(on, "文件反加密");
                    }
                }));

        root.addView(featureRow("高危命令拦截", "拦截高危/可疑编码命令，中危弹页二次确认",
                Prefs.isShield(this), new CompoundButton.OnCheckedChangeListener() {
                    @Override
                    public void onCheckedChanged(CompoundButton v, boolean on) {
                        Prefs.setShield(AdvancedActivity.this, on);
                        toast(on, "高危命令拦截");
                    }
                }));

        // ---------- 自保护与处置通道 ----------
        adminSection = section("自保护与处置通道");
        root.addView(adminSection);
        root.addView(note("Dhizuku 已授权时可用设备主人能力：Shizuku 不可用时的冻结与危险权限阻断；"
                + "防卸载自保护改为手动激活内置设备管理员，不再依赖 Dhizuku。"));
        root.addView(dhizukuProtectRow());

        // ---------- 名单管理 ----------
        listSection = section("名单管理");
        root.addView(listSection);
        root.addView(note("白名单应用整体跳过查杀；黑名单应用无视评分直接拦截（白名单优先）。"));

        root.addView(listRow(true));
        root.addView(listRow(false));

        return scroll;
    }

    /** 设备管理员防卸载自保护入口（状态 + 手动激活/立即应用）。 */
    private View permissionCenterRow() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setBackground(getDrawable(R.drawable.bg_glass_card));
        card.setMinimumHeight(dp(44));
        card.setPadding(dp(11), dp(9), dp(11), dp(9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        card.setLayoutParams(lp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView t = new TextView(this);
        t.setText("权限中心");
        t.setTextSize(14);
        t.setTextColor(0xFF212121);
        col.addView(t);
        permissionSummary = new TextView(this);
        permissionSummary.setTextSize(12);
        permissionSummary.setTextColor(0xFF6E6E6E);
        col.addView(permissionSummary);
        card.addView(col);

        TextView action = new TextView(this);
        action.setText("查看 ›");
        action.setTextSize(13);
        action.setTextColor(0xFFC62828);
        action.setPadding(dp(8), dp(8), 0, dp(8));
        action.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(AdvancedActivity.this, PermissionCenterActivity.class));
            }
        });
        card.addView(action);
        card.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(AdvancedActivity.this, PermissionCenterActivity.class));
            }
        });
        return card;
    }

    private TextView quickLink(String text, final Runnable action) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextSize(11);
        t.setTextColor(0xFFC62828);
        t.setGravity(Gravity.CENTER);
        t.setBackgroundResource(R.drawable.bg_glass_thin_button);
        t.setMinHeight(dp(30));
        t.setPadding(dp(10), 0, dp(10), 0);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, dp(30));
        lp.rightMargin = dp(6);
        t.setLayoutParams(lp);
        t.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                action.run();
            }
        });
        return t;
    }

    private void scrollTo(final View target) {
        if (scrollView == null || target == null) return;
        scrollView.post(new Runnable() {
            @Override
            public void run() {
                scrollView.smoothScrollTo(0, Math.max(0, target.getTop() - dp(8)));
            }
        });
    }

    /** 设备管理员防卸载自保护入口（状态 + 手动激活/立即应用）。 */
    private View dhizukuProtectRow() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setBackground(getDrawable(R.drawable.bg_glass_card));
        card.setMinimumHeight(dp(44));
        card.setPadding(dp(11), dp(9), dp(11), dp(9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        card.setLayoutParams(lp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView t = new TextView(this);
        t.setText("防卸载自保护（设备管理员，手动激活）");
        t.setTextSize(14);
        t.setTextColor(0xFF212121);
        col.addView(t);
        dhizukuProtectStatus = new TextView(this);
        dhizukuProtectStatus.setTextSize(12);
        dhizukuProtectStatus.setTextColor(0xFF6E6E6E);
        col.addView(dhizukuProtectStatus);
        card.addView(col);

        TextView action = new TextView(this);
        action.setText("立即应用 ›");
        action.setTextSize(13);
        action.setTextColor(0xFFC62828);
        action.setPadding(dp(8), dp(8), 0, dp(8));
        action.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                DhizukuGuard.applyNow(AdvancedActivity.this, new DhizukuGuard.ResultListener() {
                    @Override
                    public void onResult(boolean ok, String message) {
                        Toast.makeText(AdvancedActivity.this, message, Toast.LENGTH_LONG).show();
                        refresh();
                    }
                });
            }
        });
        card.addView(action);
        return card;
    }

    private TextView section(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextSize(13);
        t.setTypeface(null, Typeface.BOLD);
        t.setPadding(dp(7), 0, 0, 0);
        t.setBackgroundResource(R.drawable.bg_section_bar);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(12);
        t.setLayoutParams(lp);
        return t;
    }

    private TextView note(String text) {
        TextView t = new TextView(this);
        t.setText(text);
        t.setTextSize(12);
        t.setTextColor(0xFF6E6E6E);
        t.setPadding(0, dp(4), 0, 0);
        return t;
    }

    private View featureRow(String name, String desc,
                            boolean checked, CompoundButton.OnCheckedChangeListener l) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setBackground(getDrawable(R.drawable.bg_glass_card));
        card.setMinimumHeight(dp(44));
        card.setPadding(dp(11), dp(9), dp(11), dp(9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        card.setLayoutParams(lp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView t = new TextView(this);
        t.setText(name);
        t.setTextSize(14);
        t.setTextColor(0xFF212121);
        col.addView(t);
        TextView d = new TextView(this);
        d.setText(desc);
        d.setTextSize(12);
        d.setTextColor(0xFF6E6E6E);
        col.addView(d);
        card.addView(col);

        Switch sw = new Switch(this);
        sw.setChecked(checked);
        sw.setOnCheckedChangeListener(l);
        card.addView(sw);
        return card;
    }

    private View listRow(final boolean whitelist) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setBackground(getDrawable(R.drawable.bg_glass_card));
        card.setMinimumHeight(dp(44));
        card.setPadding(dp(11), dp(9), dp(11), dp(9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        card.setLayoutParams(lp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView t = new TextView(this);
        t.setText(whitelist ? "白名单" : "黑名单");
        t.setTextSize(14);
        t.setTextColor(0xFF212121);
        col.addView(t);
        TextView count = new TextView(this);
        count.setTextSize(12);
        count.setTextColor(0xFF6E6E6E);
        col.addView(count);
        if (whitelist) whitelistCount = count;
        else blacklistCount = count;
        card.addView(col);

        TextView manage = new TextView(this);
        manage.setText("管理 ›");
        manage.setTextSize(15);
        manage.setTextColor(0xFFC62828);
        manage.setPadding(dp(8), dp(8), 0, dp(8));
        manage.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(AdvancedActivity.this,
                        whitelist ? WhitelistActivity.class : BlacklistActivity.class));
            }
        });
        card.addView(manage);
        return card;
    }

    private void refresh() {
        boolean protect = Prefs.isProtect(this);
        masterHint.setText(protect ? "实时防护运行中，以下设置立即生效"
                : "实时防护已关闭：以下开关会保存，但需开启主界面总开关后才生效");
        int w = Prefs.getWhitelist(this).size();
        int b = Prefs.getBlacklist(this).size();
        if (whitelistCount != null) whitelistCount.setText("已添加 " + w + " 个应用");
        if (blacklistCount != null) blacklistCount.setText("已添加 " + b + " 个应用");
        if (permissionSummary != null) {
            permissionSummary.setText("无障碍 " + (a11yOn() ? "✔" : "✘")
                    + " · 悬浮窗 " + (canOverlay() ? "✔" : "✘")
                    + " · Shizuku " + (ShizukuShell.ready() ? "✔" : "✘")
                    + " · Dhizuku " + (MonitorEngine.isDhizukuReady(this) ? "✔" : "✘")
                    + " · 内置DO " + (DhizukuGuard.isSelfDeviceOwner(this) ? "✔" : "✘")
                    + " · 管理员 " + (ShieldAdminReceiver.isActive(this) ? "✔" : "✘"));
        }
        if (dhizukuProtectStatus != null) {
            boolean doActive = DhizukuGuard.isSelfDeviceOwner(this);
            boolean admin = ShieldAdminReceiver.isActive(this);
            boolean blocked = ShieldAdminReceiver.isUninstallBlocked(this);
            dhizukuProtectStatus.setText("内置 DO：" + (doActive ? "已激活" : "未激活")
                    + " · 设备管理员：" + (admin ? "已激活" : "未激活")
                    + " · 卸载封锁：" + (blocked ? "已生效"
                    : (admin ? "未生效（需设备所有者）" : "未生效"))
                    + "\n当前：" + (blocked
                    ? "疾风不可被卸载"
                    : (admin ? "卸载前需先停用管理员" : "仍可被卸载，可点右侧立即申请")));
        }
    }

    private void toast(boolean on, String label) {
        Toast.makeText(this, (on ? "已启用" : "已停用") + label, Toast.LENGTH_SHORT).show();
    }

    private boolean a11yOn() {
        try {
            String list = android.provider.Settings.Secure.getString(getContentResolver(),
                    android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            int master = android.provider.Settings.Secure.getInt(getContentResolver(),
                    android.provider.Settings.Secure.ACCESSIBILITY_ENABLED, 0);
            String self = new android.content.ComponentName(this, AutoGrantService.class)
                    .flattenToString();
            return master == 1 && list != null && list.contains(self);
        } catch (Exception e) {
            return false;
        }
    }

    private boolean canOverlay() {
        try {
            return android.provider.Settings.canDrawOverlays(this);
        } catch (Exception e) {
            return false;
        }
    }

    private int dp(int v) {
        return (int) (getResources().getDisplayMetrics().density * v);
    }
}
