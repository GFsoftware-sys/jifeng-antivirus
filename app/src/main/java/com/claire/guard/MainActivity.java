package com.claire.guard;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

public class MainActivity extends Activity {

    private TextView statusText;
    private TextView configText;
    private TextView statusMeta;
    private TextView statusFoot;
    private Button unfreezeBtn;
    /** 程序化同步总开关状态时抑制监听回调，避免重复触发防护联动。 */
    private boolean syncing = false;

    /**
     * 顶部双入口切换：免 Root（现有全部功能） / Root（占位页，后续实现）。
     * 底部液态玻璃切换栏，选中项为白色胶囊 + 红字加粗。
     */
    private void bindTopTabs() {
        final View pageFree = findViewById(R.id.page_free);
        final View pageRoot = findViewById(R.id.page_root);
        final android.widget.TextView tabFree = findViewById(R.id.tab_free);
        final android.widget.TextView tabRoot = findViewById(R.id.tab_root);

        tabFree.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pageFree.setVisibility(View.VISIBLE);
                pageRoot.setVisibility(View.GONE);
                tabFree.setBackgroundResource(R.drawable.bg_liquid_glass_pill);
                tabFree.setElevation(getResources().getDisplayMetrics().density * 2);
                tabFree.setTextColor(0xFFC62828);
                tabFree.setTypeface(null, android.graphics.Typeface.BOLD);
                tabRoot.setBackground(null);
                tabRoot.setElevation(0);
                tabRoot.setTextColor(0xFF6E6E6E);
                tabRoot.setTypeface(null, android.graphics.Typeface.NORMAL);
            }
        });

        tabRoot.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                pageFree.setVisibility(View.GONE);
                pageRoot.setVisibility(View.VISIBLE);
                tabRoot.setBackgroundResource(R.drawable.bg_liquid_glass_pill);
                tabRoot.setElevation(getResources().getDisplayMetrics().density * 2);
                tabRoot.setTextColor(0xFFC62828);
                tabRoot.setTypeface(null, android.graphics.Typeface.BOLD);
                tabFree.setBackground(null);
                tabFree.setElevation(0);
                tabFree.setTextColor(0xFF6E6E6E);
                tabFree.setTypeface(null, android.graphics.Typeface.NORMAL);
            }
        });
    }

    private void applyRealtimeBlur() {
        // 纯白背景不需要任何模糊：保留空实现，避免改动调用点
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // 先开窗口模糊，再 setContentView，避免首帧闪一下不模糊的背景
        applyRealtimeBlur();
        setContentView(R.layout.activity_main);
        bindTopTabs();

        // 未授权立即关闭总开关（联动关闭全部防护设置），再渲染界面
        ProtectionControl.ensureAuthorized(this);

        statusText = findViewById(R.id.status_text);
        configText = findViewById(R.id.config_text);
        statusMeta = findViewById(R.id.status_meta);
        statusFoot = findViewById(R.id.status_foot);

        Switch protectSwitch = findViewById(R.id.protect_switch);
        protectSwitch.setChecked(Prefs.isProtect(this));
        protectSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (syncing) return;
                if (isChecked && !ProtectionControl.hasPrivilege(MainActivity.this)) {
                    // 未授权（Dhizuku/Shizuku 都不可用）：总开关不许开启，立即回弹并引导授权
                    syncing = true;
                    buttonView.setChecked(false);
                    syncing = false;
                    Toast.makeText(MainActivity.this,
                            "未授权处置权限，实时防护无法开启。请先完成 Dhizuku 授权",
                            Toast.LENGTH_LONG).show();
                    startActivity(new Intent(MainActivity.this, SetupGuideActivity.class));
                    return;
                }
                ProtectionControl.setEnabled(MainActivity.this, isChecked);
                refresh();
            }
        });

        Button settingsBtn = findViewById(R.id.btn_settings);
        settingsBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, SettingsActivity.class));
            }
        });

        // 权限中心 / 高级设置：薄毛玻璃按钮入口
        findViewById(R.id.btn_permission_center).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, PermissionCenterActivity.class));
            }
        });
        findViewById(R.id.btn_advanced).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, AdvancedActivity.class));
            }
        });

        Button logsBtn = findViewById(R.id.btn_logs);
        logsBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(android.view.View v) {
                startActivity(new Intent(MainActivity.this, LogsActivity.class));
            }
        });

        // APK 分析：本地拆包 + 在线平台/AI 复核
        Button apkBtn = findViewById(R.id.btn_apk_analyze);
        apkBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, ApkAnalyzeActivity.class));
            }
        });

        Button monitorBtn = findViewById(R.id.btn_monitor);
        monitorBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, MonitorActivity.class));
            }
        });

        // 进程管理悬浮窗：独立窗口，Activity 退到后台也保留
        findViewById(R.id.btn_process_manager).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                com.claire.guard.process.ProcessManagerWindowController.Companion
                        .toggle(MainActivity.this);
            }
        });

        // 扩展模式已移入「实时防护设置」页，作为可开关的防护选项

        // 模式切换已并入防护设置页（下滑可见模式区），此处删除原模式切换按钮
        // （原「防护设置」按钮与「实时防护设置」指向同一页面，属重复入口，已删除；
        //   白名单入口保留在「行为与权限监控」页与紧急介入面板，避免主界面重复）

        unfreezeBtn = findViewById(R.id.btn_unfreeze);
        unfreezeBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                unfreezeAll();
            }
        });

        // 打开即检测 Dhizuku 安装情况，缺失进入权限配置引导页（唯一安装引导入口，
        // 授权在 Dhizuku 应用内完成，本应用不依赖 Shizuku）
        if (SetupGuideActivity.needed(MainActivity.this)) {
            startActivity(new Intent(MainActivity.this, SetupGuideActivity.class));
        } else if (Prefs.isOcr(this) && !OcrCaptureService.isRunning()
                && !Prefs.isOcrCaptureSkip(this)) {
            // 锁机病毒防护开着但采集服务没在跑（如重启后录屏授权失效）→ 重新授权；
            // 用户明确拒绝过录屏授权则不再反复弹（覆盖窗检测不受影响）
            startActivity(new Intent(MainActivity.this, OcrConsentActivity.class));
        }

        refresh();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 未授权立即关闭总开关（关闭联动关闭全部防护设置）
        boolean running = ProtectionControl.ensureAuthorized(this);
        Switch protectSwitch = findViewById(R.id.protect_switch);
        if (protectSwitch.isChecked() != running) {
            syncing = true;
            protectSwitch.setChecked(running);
            syncing = false;
        }
        WallpaperGuard.ensureBaseline(this);
        refresh();
    }

    private void refresh() {
        boolean on = Prefs.isProtect(this);
        boolean authorized = ProtectionControl.hasPrivilege(this);
        int frozen = Prefs.getFrozenApps(this).size();

        if (!authorized) {
            statusText.setText("未授权处置权限");
            configText.setText("请先完成 Dhizuku 或 Shizuku 授权");
            statusMeta.setText("当前没有可用的冻结/吊销处置通道");
            statusFoot.setText("打开权限中心查看缺少的授权");
        } else {
            statusText.setText(on ? "实时防护运行中" : "实时防护已停用");
            configText.setText((on ? "已激活" : "已停用")
                    + " · " + (Prefs.isStrict(this) ? "严格模式" : "日常模式")
                    + " · 启发式" + (Prefs.isHeuristic(this) ? "开" : "关")
                    + " · 行为监控" + (Prefs.isMonitor(this) ? "开" : "关"));
            statusMeta.setText("锁机防护" + (Prefs.isOcr(this) ? "开" : "关")
                    + " · 壁纸防护" + (Prefs.isWallpaperGuard(this) ? "开" : "关")
                    + " · 文件反加密" + (Prefs.isFileGuard(this) ? "开" : "关")
                    + " · 高危命令拦截" + (Prefs.isShield(this) ? "开" : "关"));
            statusFoot.setText("防护引擎" + (on ? "工作中" : "已停止")
                    + (frozen > 0 ? " · 已冻结 " + frozen + " 个应用" : ""));
        }
        statusText.setTextColor(on && authorized
                ? getResources().getColor(R.color.status_on, getTheme())
                : getResources().getColor(R.color.status_off, getTheme()));

        unfreezeBtn.setText(frozen > 0
                ? "一键解冻全部（已冻结 " + frozen + "）" : "一键解冻全部");
    }

    private void unfreezeAll() {
        final java.util.List<String> frozen = new java.util.ArrayList<>(Prefs.getFrozenApps(this));
        if (frozen.isEmpty()) {
            Toast.makeText(this, "当前没有被冻结的应用", Toast.LENGTH_SHORT).show();
            return;
        }
        unfreezeBtn.setEnabled(false);
        new Thread(new Runnable() {
            @Override
            public void run() {
                // 冻结统一走 Shizuku 通道（pm disable-user / pm suspend），解冻同样走它；
                // Shizuku 不可用时用 Dhizuku 解除隐藏冻结（否则图标永远不会回到桌面）
                int n = ShizukuShell.enableAll(MainActivity.this, frozen);
                if (n == 0) {
                    n = DhizukuGuard.unfreezeSync(MainActivity.this, frozen);
                }
                final int restored = n;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        unfreezeBtn.setEnabled(true);
                        if (restored > 0) {
                            Prefs.addLog(MainActivity.this, "一键解冻：已恢复 "
                                    + restored + " 个被冻结应用");
                            Toast.makeText(MainActivity.this,
                                    restored < frozen.size()
                                            ? "已解冻 " + restored + " 个；还有 "
                                              + (frozen.size() - restored)
                                              + " 个可能被 Dhizuku 隐藏，请先在权限中心授权 Dhizuku 后再试"
                                            : "已解冻 " + restored + " 个应用",
                                    Toast.LENGTH_LONG).show();
                        } else {
                            Toast.makeText(MainActivity.this,
                                    "解冻失败：Shizuku 通道不可用，请先在权限页完成 Shizuku 授权",
                                    Toast.LENGTH_LONG).show();
                        }
                        refresh();
                    }
                });
            }
        }).start();
    }
}