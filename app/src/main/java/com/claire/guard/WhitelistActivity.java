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
 * 白名单管理：加入白名单的应用被自动防护整体跳过
 * （不评分/不查杀/不冻结/不进扫描结果），手动切断仍可在行为与权限监控使用。
 */
public class WhitelistActivity extends Activity {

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
        title.setText("白名单");
        title.setTextSize(22);
        title.setTypeface(null, Typeface.BOLD);
        title.setPadding(0, pad, 0, pad / 2);
        root.addView(title);

        TextView desc = new TextView(this);
        desc.setText("白名单内的应用被自动防护整体跳过：不评分、不查杀、不冻结、不进扫描结果。\n"
                + "如果某应用被误杀或属于你信任的工具（如自动化脚本、企业管控），加白即可；"
                + "恶意应用请勿加白。");
        desc.setTextSize(13);
        desc.setTextColor(Color.GRAY);
        desc.setPadding(0, 0, 0, pad);
        root.addView(desc);

        Button add = new Button(this);
        add.setText("从已装应用中添加");
        add.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showAppPicker();
            }
        });
        root.addView(add);

        java.util.Set<String> whitelist = Prefs.getWhitelist(this);
        if (whitelist.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("白名单为空");
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(0, pad * 2, 0, 0);
            empty.setTextColor(Color.GRAY);
            root.addView(empty);
        } else {
            List<String> sorted = new ArrayList<>(whitelist);
            Collections.sort(sorted);
            for (final String pkg : sorted) {
                root.addView(entryRow(pkg, pad));
            }
        }
        return scroll;
    }

    /** 单个白名单条目：应用名 + 包名 + 移除按钮。 */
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

        Button remove = new Button(this, null, android.R.attr.borderlessButtonStyle);
        remove.setText("移除");
        remove.setTextColor(Color.rgb(0xC6, 0x28, 0x28));
        remove.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Prefs.removeWhitelist(WhitelistActivity.this, pkg);
                Prefs.addLog(WhitelistActivity.this, "白名单：已移除 " + labelOf(pkg) + "（" + pkg + "）");
                Toast.makeText(WhitelistActivity.this, "已移出白名单", Toast.LENGTH_SHORT).show();
                setContentView(buildUi());
            }
        });
        row.addView(remove);
        return row;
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
        java.util.Set<String> whitelist = Prefs.getWhitelist(this);

        List<String[]> options = new ArrayList<>(); // [展示名, 包名]
        for (PackageInfo pi : pkgs) {
            if (whitelist.contains(pi.packageName)) continue;
            try {
                if ((pi.applicationInfo.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) {
                    continue; // 系统应用不进白名单候选（自动防护本就不监控它们）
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
                .setTitle("选择要加白的应用")
                .setItems(labels, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        if (which < 0 || which >= pkgArray.length) return;
                        String pkg = pkgArray[which];
                        if (Prefs.addWhitelist(WhitelistActivity.this, pkg)) {
                            Prefs.addLog(WhitelistActivity.this,
                                    "白名单：已添加 " + labelOf(pkg) + "（" + pkg + "），自动防护不再查杀该应用");
                            Toast.makeText(WhitelistActivity.this, "已加入白名单", Toast.LENGTH_SHORT).show();
                        } else {
                            Toast.makeText(WhitelistActivity.this, "已在白名单中", Toast.LENGTH_SHORT).show();
                        }
                        setContentView(buildUi());
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }
}
