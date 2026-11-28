package com.claire.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 黑名单管理：拉黑 = 用户确认威胁。黑名单应用无视评分与模式，
 * 自动防护（轮询/安装即检/前台告警）全部立即拦截（吊销权限+结束进程，不卸载）。
 * 白名单优先于黑名单；默认桌面的硬保护不受黑名单影响（仍不自动处置）。
 */
public class BlacklistActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
    }

    @Override
    protected void onResume() {
        super.onResume();
        setContentView(buildUi());
    }

    private View buildUi() {
        int pad = (int) (getResources().getDisplayMetrics().density * 16);

        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);

        TextView title = new TextView(this);
        title.setText("黑名单");
        title.setTextSize(22);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(Color.rgb(0xC6, 0x28, 0x28));
        title.setPadding(0, pad, 0, pad / 2);
        root.addView(title);

        TextView desc = new TextView(this);
        desc.setText("拉黑 = 你确认它是恶意应用：无视评分，日常/严格模式都自动拦截"
                + "（吊销危险权限并结束进程，不卸载，误判可一键解冻）。"
                + "前台运行会收到告警；新装/更新即检同样立即拦截。\n"
                + "白名单优先于黑名单；当前默认桌面不会被自动拦截（避免系统无桌面可用）。");
        desc.setTextSize(13);
        desc.setTextColor(Color.GRAY);
        desc.setPadding(0, 0, 0, pad);
        root.addView(desc);

        Button add = new Button(this);
        add.setText("从已装应用中添加并拦截");
        add.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showAppPicker();
            }
        });
        root.addView(add);

        java.util.Set<String> blacklist = Prefs.getBlacklist(this);
        if (blacklist.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("黑名单为空");
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(0, pad * 2, 0, 0);
            empty.setTextColor(Color.GRAY);
            root.addView(empty);
        } else {
            List<String> sorted = new ArrayList<>(blacklist);
            Collections.sort(sorted);
            for (final String pkg : sorted) {
                root.addView(entryRow(pkg, pad));
            }
        }
        return scroll;
    }

    /** 单个黑名单条目：应用名 + 包名 + 立即拦截 / 移除。 */
    private View entryRow(final String pkg, int pad) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, pad / 2, 0, pad / 2);

        LinearLayout textCol = new LinearLayout(this);
        textCol.setOrientation(LinearLayout.VERTICAL);
        textCol.setLayoutParams(new LinearLayout.LayoutParams(0,
                LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView name = new TextView(this);
        name.setText(labelOf(pkg));
        name.setTextSize(15);
        textCol.addView(name);

        TextView pkgView = new TextView(this);
        pkgView.setText(pkg);
        pkgView.setTextSize(11);
        pkgView.setTextColor(Color.GRAY);
        textCol.addView(pkgView);
        row.addView(textCol);

        Button intercept = new Button(this, null, android.R.attr.borderlessButtonStyle);
        intercept.setText("立即拦截");
        intercept.setTextColor(Color.rgb(0xC6, 0x28, 0x28));
        intercept.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                interceptNow(pkg);
            }
        });
        row.addView(intercept);

        Button remove = new Button(this, null, android.R.attr.borderlessButtonStyle);
        remove.setText("移除");
        remove.setTextColor(Color.GRAY);
        remove.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Prefs.removeBlacklist(BlacklistActivity.this, pkg);
                Prefs.addLog(BlacklistActivity.this, "黑名单：已移除 " + labelOf(pkg) + "（" + pkg + "）");
                Toast.makeText(BlacklistActivity.this, "已移出黑名单（权限未恢复，如需恢复请在系统设置授予）",
                        Toast.LENGTH_LONG).show();
                setContentView(buildUi());
            }
        });
        row.addView(remove);
        return row;
    }

    /** 手动触发拦截：立即评估并切断该应用的危险权限 + 结束进程。 */
    private void interceptNow(final String pkg) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final MonitorEngine.AppRisk risk = MonitorEngine.assess(BlacklistActivity.this, pkg);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (risk == null) {
                            Toast.makeText(BlacklistActivity.this, "应用未安装或已被加白", Toast.LENGTH_SHORT).show();
                            return;
                        }
                        int count = MonitorEngine.cut(BlacklistActivity.this, risk);
                        if (count >= 0) {
                            Prefs.addLog(BlacklistActivity.this, "【拦截】黑名单应用 " + risk.label
                                    + "：已吊销 " + count + " 项危险权限并结束进程（手动触发）");
                            Toast.makeText(BlacklistActivity.this,
                                    "已吊销 " + count + " 项危险权限并结束进程", Toast.LENGTH_LONG).show();
                        } else {
                            Prefs.addLog(BlacklistActivity.this, "【拦截】黑名单应用 " + risk.label
                                    + "：已结束进程（Dhizuku 未授权，未能吊销权限）");
                            Toast.makeText(BlacklistActivity.this,
                                    "已结束进程；Dhizuku 未授权未能吊销权限", Toast.LENGTH_LONG).show();
                        }
                    }
                });
            }
        }).start();
    }

    private String labelOf(String pkg) {
        try {
            return getPackageManager().getApplicationInfo(pkg, 0)
                    .loadLabel(getPackageManager()).toString();
        } catch (Exception e) {
            return pkg;
        }
    }

    private void showAppPicker() {
        PackageManager pm = getPackageManager();
        List<PackageInfo> pkgs = pm.getInstalledPackages(0);
        java.util.Set<String> blacklist = Prefs.getBlacklist(this);
        java.util.Set<String> whitelist = Prefs.getWhitelist(this);

        List<String[]> options = new ArrayList<>(); // [展示名, 包名]
        for (PackageInfo pi : pkgs) {
            if (blacklist.contains(pi.packageName) || whitelist.contains(pi.packageName)) continue;
            if (pi.packageName.equals(getPackageName())) continue;
            try {
                if ((pi.applicationInfo.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) {
                    continue; // 系统应用不支持吊销权限，不进黑名单候选
                }
            } catch (Exception ignored) {
            }
            options.add(new String[]{pi.applicationInfo.loadLabel(pm) + "", pi.packageName});
        }
        if (options.isEmpty()) {
            Toast.makeText(this, "没有可添加的应用", Toast.LENGTH_SHORT).show();
            return;
        }
        Collections.sort(options, new java.util.Comparator<String[]>() {
            @Override
            public int compare(String[] a, String[] b) {
                return a[0].compareToIgnoreCase(b[0]);
            }
        });

        String[] labels = new String[options.size()];
        final String[] pkgArray = new String[options.size()];
        for (int i = 0; i < options.size(); i++) {
            labels[i] = options.get(i)[0] + "（" + options.get(i)[1] + "）";
            pkgArray[i] = options.get(i)[1];
        }
        new AlertDialog.Builder(this)
                .setTitle("选择要拉黑的应用")
                .setItems(labels, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        if (which < 0 || which >= pkgArray.length) return;
                        confirmAdd(pkgArray[which]);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 二次确认后加入黑名单，并立即拦截一次。 */
    private void confirmAdd(final String pkg) {
        new AlertDialog.Builder(this)
                .setTitle("加入黑名单并立即拦截？")
                .setMessage("「" + labelOf(pkg) + "」将被自动拦截：吊销其全部危险权限并结束进程"
                        + "（不卸载）。此后日常/严格模式都会持续拦截该应用。")
                .setPositiveButton("拉黑并拦截", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        if (Prefs.addBlacklist(BlacklistActivity.this, pkg)) {
                            Prefs.addLog(BlacklistActivity.this, "黑名单：已添加 " + labelOf(pkg)
                                    + "（" + pkg + "），将自动拦截该应用");
                        } else {
                            Toast.makeText(BlacklistActivity.this, "已在黑名单中", Toast.LENGTH_SHORT).show();
                        }
                        setContentView(buildUi());
                        interceptNow(pkg);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }
}
