package com.claire.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.ListView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.rosan.dhizuku.api.Dhizuku;
import com.rosan.dhizuku.api.DhizukuRequestPermissionListener;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

public class MonitorActivity extends Activity {

    private final List<MonitorEngine.AppRisk> results = new ArrayList<>();
    private final List<String> rows = new ArrayList<>();
    private ArrayAdapter<String> adapter;
    private TextView statusText;
    private TextView dhizukuStatus;
    private Switch monitorSwitch;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_monitor);

        statusText = findViewById(R.id.status_text);
        dhizukuStatus = findViewById(R.id.dhizuku_status_text);
        monitorSwitch = findViewById(R.id.monitor_switch);
        Button scanBtn = findViewById(R.id.btn_scan);
        Button dhizukuBtn = findViewById(R.id.btn_dhizuku);
        Button blacklistBtn = findViewById(R.id.btn_blacklist);
        Button whitelistBtn = findViewById(R.id.btn_whitelist);
        Button interceptBtn = findViewById(R.id.btn_intercept);

        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, rows);
        ListView list = findViewById(R.id.result_list);
        list.setAdapter(adapter);
        list.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                if (position < results.size()) confirmCut(results.get(position));
            }
        });

        monitorSwitch.setChecked(Prefs.isMonitor(this));
        monitorSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                Prefs.setMonitor(MonitorActivity.this, isChecked);
                if (isChecked) {
                    startService(new Intent(MonitorActivity.this, MonitorService.class));
                    Toast.makeText(MonitorActivity.this, "已在后台持续监控（状态栏可停止）", Toast.LENGTH_LONG).show();
                } else {
                    stopService(new Intent(MonitorActivity.this, MonitorService.class));
                    Toast.makeText(MonitorActivity.this, "已停止后台监控", Toast.LENGTH_SHORT).show();
                }
            }
        });

        scanBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                scan();
            }
        });

        dhizukuBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                requestDhizukuPermission();
            }
        });

        blacklistBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MonitorActivity.this, BlacklistActivity.class));
            }
        });

        whitelistBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MonitorActivity.this, WhitelistActivity.class));
            }
        });

        interceptBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                EmergencyActivity.launch(MonitorActivity.this,
                        new Intent(MonitorActivity.this, EmergencyActivity.class), true);
            }
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshDhizukuStatus();
        monitorSwitch.setChecked(Prefs.isMonitor(this));
    }

    private void refreshDhizukuStatus() {
        boolean granted = DhizukuGuard.isSelfDeviceOwner(this);
        dhizukuStatus.setText(granted
                ? "内置设备所有者已激活 · 命中风险将真实吊销该应用权限（不删除应用）"
                : "内置设备所有者未激活 · 命中风险将结束进程并引导手动处理");
        dhizukuStatus.setTextColor(getResources().getColor(
                granted ? R.color.status_on : R.color.status_off, getTheme()));
    }

    private void requestDhizukuPermission() {
        startActivity(new Intent(this, PermissionCenterActivity.class));
    }

    private void scan() {
        statusText.setText("正在扫描…");
        new Thread(new Runnable() {
            @Override
            public void run() {
                final List<MonitorEngine.AppRisk> apps = MonitorEngine.scan(MonitorActivity.this);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        results.clear();
                        results.addAll(apps);
                        rows.clear();
                        for (MonitorEngine.AppRisk app : results) rows.add(app.rowText());
                        if (rows.isEmpty()) rows.add("未发现风险应用");
                        adapter.notifyDataSetChanged();

                        String time = new SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(new Date());
                        statusText.setText("上次扫描 " + time + " · 命中 " + results.size()
                                + " 个应用 · 点击列表中的应用可手动切断其权限");
                    }
                });
            }
        }).start();
    }

    private void confirmCut(final MonitorEngine.AppRisk app) {
        StringBuilder msg = new StringBuilder("「").append(app.label).append("」风险特征：");
        if (app.signature != null) {
            msg.append("\n【签名确诊】").append(app.signature);
        }
        if (!app.reasons.isEmpty()) {
            msg.append(msg.length() > 0 ? "\n" : "").append(app.reasons);
        }
        msg.append("\n评分：").append(app.score).append(app.signature != null ? "（签名确诊）" : "（阈值 " + MonitorEngine.riskThreshold(this) + "）")
                .append("\n已授予危险权限：").append(app.granted).append(" 项\n\n")
                .append(app.signature != null
                        ? "确诊木马将真实吊销其全部危险权限、摘除设备管理员/解除卸载保护并结束进程。是否继续？"
                        : "将真实吊销其已授予的危险权限并结束进程，不会删除该应用。是否继续？");
        new AlertDialog.Builder(this)
                .setTitle(app.signature != null ? "确诊木马 · 紧急切断" : (app.risk ? "紧急切断权限" : "手动切断权限"))
                .setMessage(msg.toString())
                .setPositiveButton("切断", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        cut(app);
                    }
                })
                .setNeutralButton("加入白名单", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        if (Prefs.addWhitelist(MonitorActivity.this, app.pkg)) {
                            Prefs.addLog(MonitorActivity.this, "白名单：已添加 " + app.label
                                    + "（" + app.pkg + "），自动防护不再查杀该应用");
                            Toast.makeText(MonitorActivity.this,
                                    "已加入白名单，自动防护将跳过该应用", Toast.LENGTH_LONG).show();
                        } else {
                            Toast.makeText(MonitorActivity.this, "已在白名单中", Toast.LENGTH_SHORT).show();
                        }
                        scan();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void cut(MonitorEngine.AppRisk app) {
        int count = MonitorEngine.cut(this, app);

        if (count >= 0) {
            Prefs.addLog(this, "已吊销 " + app.label + " " + count + " 项危险权限并结束进程（手动切断）");
            showResultDialog("已切断权限",
                    "已通过内置设备所有者真实吊销「" + app.label + "」的 " + count + " 项危险权限并结束进程。"
                            + (app.signature != null ? "该应用已确诊为木马，建议直接卸载。" : "应用本体保留，不会被删除。"),
                    app.pkg);
            scan();
        } else {
            Prefs.addLog(this, "紧急处置：" + app.label + "已结束进程，未吊销权限（内置 DO 未激活）");
            showResultDialog("仅结束了进程",
                    "内置设备所有者未激活，只能结束「" + app.label + "」的进程，无法吊销权限。"
                            + "请先到权限中心申请设备所有者，或前往系统设置手动吊销。", app.pkg);
        }
    }

    private void showResultDialog(String title, String message, final String pkg) {
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton("前往系统设置", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.fromParts("package", pkg, null));
                        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        try {
                            startActivity(intent);
                        } catch (ActivityNotFoundException e) {
                            Toast.makeText(MonitorActivity.this, "无法打开应用详情页", Toast.LENGTH_SHORT).show();
                        }
                    }
                })
                .setNegativeButton("确定", null)
                .show();
    }
}
