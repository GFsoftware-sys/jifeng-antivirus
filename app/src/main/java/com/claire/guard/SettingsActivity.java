package com.claire.guard;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.CompoundButton;
import android.widget.RadioGroup;
import android.widget.Switch;
import android.widget.Toast;

public class SettingsActivity extends Activity {

    private Switch protectSwitch;
    private Switch heuristicSwitch;
    private Switch monitorSwitch;
    private Switch ocrSwitch;
    private Switch wallpaperSwitch;
    private Switch fileGuardSwitch;
    private Switch chainPunishSwitch;
    private android.widget.RadioGroup modeGroup;
    private Switch pluginBehaviorSwitch;
    private Switch quarantineUpgradeSwitch;
    private Switch deepScanSwitch;
    private Switch uninstallProtectSwitch;
    private Switch firstRunCheckSwitch;
    private android.widget.TextView extensionModeStatus;
    private android.widget.TextView thresholdValue;
    private android.widget.RadioGroup threatActionGroup;
    /** 程序化同步开关状态时抑制监听回调，避免联动动画误触发设置写入。 */
    private boolean syncing = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_settings);

        protectSwitch = findViewById(R.id.protect_switch);
        heuristicSwitch = findViewById(R.id.heuristic_switch);
        monitorSwitch = findViewById(R.id.monitor_switch);
        ocrSwitch = findViewById(R.id.ocr_switch);
        wallpaperSwitch = findViewById(R.id.wallpaper_switch);
        fileGuardSwitch = findViewById(R.id.file_guard_switch);
        chainPunishSwitch = findViewById(R.id.chain_punish_switch);
        modeGroup = findViewById(R.id.mode_group);
        pluginBehaviorSwitch = findViewById(R.id.plugin_behavior_switch);
        quarantineUpgradeSwitch = findViewById(R.id.quarantine_upgrade_switch);
        deepScanSwitch = findViewById(R.id.deep_scan_switch);
        uninstallProtectSwitch = findViewById(R.id.uninstall_protect_switch);
        firstRunCheckSwitch = findViewById(R.id.first_run_check_switch);
        extensionModeStatus = findViewById(R.id.extension_mode_status);
        thresholdValue = findViewById(R.id.threshold_value);
        threatActionGroup = findViewById(R.id.threat_action_group);

        bindProtect();
        bindHeuristic();
        bindMonitor();
        bindOcr();
        bindWallpaper();
        bindFileGuard();
        bindChainPunish();
        bindModeSelector();
        bindPluginBehavior();
        bindQuarantineUpgrade();
        bindDeepScan();
        bindUninstallProtect();
        bindThreatResponse();
        bindDisposal();
        bindThresholdManage();
        bindVolumeTrigger();
        bindVolumeCap();
        bindAdvanced();
        refreshSwitches();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 未授权处置权限：总开关立即关闭并联动关闭全部防护设置
        ProtectionControl.ensureAuthorized(this);
        refreshSwitches();
    }

    /**
     * 防护总开关：
     *  - 未授权（Dhizuku/Shizuku 都不可用）时不许开启，立即回弹并引导授权；
     *  - 关闭 = 联动关闭全部防护设置并停止监控服务；
     *  - 开启 = 打开全部对应子开关并启动监控服务。
     */
    private void bindProtect() {
        protectSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (syncing) return;
                if (isChecked && !ProtectionControl.hasPrivilege(SettingsActivity.this)) {
                    syncing = true;
                    buttonView.setChecked(false);
                    syncing = false;
                    Toast.makeText(SettingsActivity.this,
                            "未授权处置权限，实时防护无法开启。请先完成 Dhizuku 授权",
                            Toast.LENGTH_LONG).show();
                    startActivity(new Intent(SettingsActivity.this, SetupGuideActivity.class));
                    return;
                }
                ProtectionControl.setEnabled(SettingsActivity.this, isChecked);
                if (isChecked) {
                    // 录屏授权：系统限制每次开机都要重新同意；拒绝只失去真 OCR 话术路径，
                    // 覆盖窗检测不受影响（OcrConsentActivity 内有说明）
                    if (!OcrCaptureService.isRunning() && !Prefs.isOcrCaptureSkip(SettingsActivity.this)) {
                        startActivity(new Intent(SettingsActivity.this, OcrConsentActivity.class));
                    }
                    // 壁纸防护已随总开关开启：立即以当前壁纸为保护基线
                    WallpaperGuard.protectCurrent(SettingsActivity.this);
                }
                refreshSwitches();
                Toast.makeText(SettingsActivity.this,
                        isChecked ? "已开启实时防护（全部防护设置已开启）"
                                  : "已关闭实时防护（全部防护设置已联动关闭）",
                        Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void bindHeuristic() {
        heuristicSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setHeuristic(SettingsActivity.this, isChecked);
                toast(isChecked, "启发式引擎");
            }
        });
    }

    private void bindMonitor() {
        monitorSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setMonitor(SettingsActivity.this, isChecked);
                toast(isChecked, "行为与权限监控");
            }
        });
    }

    private void bindOcr() {
        ocrSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setOcr(SettingsActivity.this, isChecked);
                if (isChecked) {
                    if (!OcrCaptureService.isRunning()) {
                        startActivity(new Intent(SettingsActivity.this, OcrConsentActivity.class));
                    }
                } else {
                    stopService(new Intent(SettingsActivity.this, OcrCaptureService.class));
                }
                toast(isChecked, "锁机病毒防护");
            }
        });
    }

    /** 文件反加密：开启即释放蜜罐；关闭立即清理蜜罐与基线。默认随模式（日常关/严格开）。 */
    private void bindFileGuard() {
        fileGuardSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setFileGuard(SettingsActivity.this, isChecked);
                if (isChecked) {
                    FileGuard.start(SettingsActivity.this);
                    FileGuard.deployNow(SettingsActivity.this);
                    Toast.makeText(SettingsActivity.this,
                            "已启用文件反加密：蜜罐文件已释放", Toast.LENGTH_SHORT).show();
                } else {
                    FileGuard.removeHoneypots(SettingsActivity.this);
                    toast(false, "文件反加密");
                }
            }
        });
    }

    /** 锁机拦截连坐：命中锁机病毒时是否把其它评分过线应用一并处置（默认关闭）。 */
    private void bindChainPunish() {
        chainPunishSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setChainPunish(SettingsActivity.this, isChecked);
                toast(isChecked, "锁机拦截连坐处置");
            }
        });
    }

    /**
     * 基础 / 扩展二选一（沿用改动前日常 / 严格的单选样式）。
     * 选扩展模式时把处置同步给 AxManager 插件（shell 权限持久压制），
     * 并导出最新插件引导用户在 AxManager 中启用；切回基础模式时通知插件解除全部持久压制。
     */
    private void bindModeSelector() {
        modeGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                if (syncing) return;
                boolean extension = checkedId == R.id.mode_extension_radio;
                if (extension == Prefs.isExtensionMode(SettingsActivity.this)) {
                    refreshExtensionStatus();
                    return;
                }
                Prefs.setExtensionMode(SettingsActivity.this, extension);
                AxeronBridge.syncPluginConfig(SettingsActivity.this);
                if (extension) {
                    toast(true, "扩展模式（交由 AxManager 插件持久压制）");
                    // 检测 AxManager / 导出插件 / 未安装则跳下载页，统一走 ExtensionMode
                    ExtensionMode.launch(SettingsActivity.this);
                } else {
                    AxeronBridge.releaseAll(SettingsActivity.this);
                    toast(false, "扩展模式（插件解除全部持久压制）");
                }
                refreshSwitches();
            }
        });
    }

    /**
     * 高级打断开关：默认开启。
     * 关闭时插件只处理疾风下发的明确处置，不再按自启次数封堵/升级。
     */
    private void bindPluginBehavior() {
        pluginBehaviorSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setPluginBehaviorKill(SettingsActivity.this, isChecked);
                AxeronBridge.syncPluginConfig(SettingsActivity.this);
                refreshExtensionStatus();
                toast(isChecked, "高级打断");
            }
        });
    }

    /**
     * 10 次处置升级：默认开启。
     * 关闭后插件只做基础上限封堵，不升级为冻结+循环强停+强制卸载。
     */
    private void bindQuarantineUpgrade() {
        quarantineUpgradeSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setQuarantineUpgrade(SettingsActivity.this, isChecked);
                AxeronBridge.syncPluginConfig(SettingsActivity.this);
                refreshExtensionStatus();
                toast(isChecked, "10 次处置升级");
            }
        });
    }

    /**
     * 安装即深度分析开关：默认开启。
     * 关闭后装包只做 Manifest 特征，不拆 APK、不比对签名基线。
     */
    private void bindDeepScan() {
        deepScanSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setDeepInstallScan(SettingsActivity.this, isChecked);
                toast(isChecked, "安装即深度分析");
            }
        });
    }

    /**
     * 防卸载保护开关：关闭时彻底解除设备所有者/管理员与卸载封锁，
     * 让用户可以在系统设置或 adb 中正常卸载疾风。
     */
    private void bindUninstallProtect() {
        uninstallProtectSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                if (isChecked) {
                    boolean ok = ShieldAdminReceiver.setUninstallBlocked(SettingsActivity.this, true);
                    if (!ok) {
                        Toast.makeText(SettingsActivity.this,
                                "当前系统拒绝卸载封锁，请先到权限中心申请内置设备所有者",
                                Toast.LENGTH_LONG).show();
                        refreshSwitches();
                    }
                } else {
                    new android.app.AlertDialog.Builder(SettingsActivity.this)
                            .setTitle("关闭防卸载保护？")
                            .setMessage("将解除设备管理员/设备所有者并取消卸载封锁。"
                                    + "疾风可以被正常卸载，冻结/断权能力也会一并失去。")
                            .setPositiveButton("解除并允许卸载",
                                    new android.content.DialogInterface.OnClickListener() {
                                        @Override
                                        public void onClick(android.content.DialogInterface d, int w) {
                                            boolean ok = DhizukuGuard.releaseForUninstall(
                                                    SettingsActivity.this);
                                            Toast.makeText(SettingsActivity.this,
                                                    ok ? "已解除防卸载保护，现在可以卸载疾风"
                                                            : "解除未完全成功，请到系统设置手动停用管理员",
                                                    Toast.LENGTH_LONG).show();
                                            refreshSwitches();
                                        }
                                    })
                            .setNegativeButton("取消",
                                    new android.content.DialogInterface.OnClickListener() {
                                        @Override
                                        public void onClick(android.content.DialogInterface d, int w) {
                                            refreshSwitches();
                                        }
                                    })
                            .show();
                }
            }
        });
    }

    /** 威胁响应：立即冻结 / 悬浮窗提示用户，以及新应用首次运行检测开关。 */
    private void bindThreatResponse() {
        threatActionGroup.setOnCheckedChangeListener(new android.widget.RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(android.widget.RadioGroup group, int checkedId) {
                if (syncing) return;
                Prefs.setThreatAction(SettingsActivity.this,
                        checkedId == R.id.threat_freeze_radio
                                ? Prefs.THREAT_FREEZE : Prefs.THREAT_PROMPT);
                Toast.makeText(SettingsActivity.this,
                        checkedId == R.id.threat_freeze_radio
                                ? "检测到威胁将立即冻结"
                                : "检测到威胁将弹出悬浮窗提示",
                        Toast.LENGTH_SHORT).show();
            }
        });
        firstRunCheckSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setFirstRunCheck(SettingsActivity.this, isChecked);
                toast(isChecked, "新应用第一次运行时先检测");
            }
        });
    }

    /** 高级设置：自定义防护模式（功能开关）、白名单/黑名单加减。 */
    private void bindAdvanced() {
        findViewById(R.id.btn_advanced).setOnClickListener(new android.view.View.OnClickListener() {
            @Override
            public void onClick(android.view.View v) {
                startActivity(new Intent(SettingsActivity.this, AdvancedActivity.class));
            }
        });
    }

    /** 壁纸防护：开启即把当前壁纸设为保护基线（两个模式默认开启）。 */
    private void bindWallpaper() {
        wallpaperSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton v, boolean isChecked) {
                if (syncing) return;
                Prefs.setWallpaperGuard(SettingsActivity.this, isChecked);
                if (isChecked) {
                    WallpaperGuard.protectCurrent(SettingsActivity.this);
                    Toast.makeText(SettingsActivity.this,
                            "已启用壁纸防护：当前壁纸已设为保护基线", Toast.LENGTH_SHORT).show();
                } else {
                    toast(false, "壁纸防护");
                }
            }
        });
    }

    /** 子开关状态与总开关强绑定：总开关关 → 子开关全部置灰关闭。 */
    private void refreshSwitches() {
        boolean on = Prefs.isProtect(this);
        syncing = true;
        protectSwitch.setChecked(on);
        heuristicSwitch.setChecked(Prefs.isHeuristic(this));
        monitorSwitch.setChecked(Prefs.isMonitor(this));
        ocrSwitch.setChecked(Prefs.isOcr(this));
        wallpaperSwitch.setChecked(Prefs.isWallpaperGuard(this));
        fileGuardSwitch.setChecked(Prefs.isFileGuard(this));
        chainPunishSwitch.setChecked(Prefs.isChainPunish(this));
        modeGroup.check(Prefs.isExtensionMode(this)
                ? R.id.mode_extension_radio : R.id.mode_basic_radio);
        pluginBehaviorSwitch.setChecked(Prefs.isPluginBehaviorKill(this));
        quarantineUpgradeSwitch.setChecked(Prefs.isQuarantineUpgrade(this));
        deepScanSwitch.setChecked(Prefs.isDeepInstallScan(this));
        uninstallProtectSwitch.setChecked(
                ShieldAdminReceiver.isActive(this) || DhizukuGuard.isSelfDeviceOwner(this));
        threatActionGroup.check(Prefs.THREAT_FREEZE.equals(Prefs.getThreatAction(this))
                ? R.id.threat_freeze_radio : R.id.threat_prompt_radio);
        firstRunCheckSwitch.setChecked(Prefs.isFirstRunCheck(this));
        syncing = false;

        heuristicSwitch.setEnabled(on);
        monitorSwitch.setEnabled(on);
        ocrSwitch.setEnabled(on);
        wallpaperSwitch.setEnabled(on);
        fileGuardSwitch.setEnabled(on);
        chainPunishSwitch.setEnabled(on);
        pluginBehaviorSwitch.setEnabled(on && Prefs.isExtensionMode(this));
        quarantineUpgradeSwitch.setEnabled(on && Prefs.isExtensionMode(this));
        deepScanSwitch.setEnabled(on);
        firstRunCheckSwitch.setEnabled(on);
        refreshExtensionStatus();
        refreshThresholdValue();
    }

    private void refreshExtensionStatus() {
        if (extensionModeStatus == null) return;
        if (!Prefs.isExtensionMode(this)) {
            extensionModeStatus.setText("扩展模式-未启用");
        } else if (Prefs.isPluginBehaviorKill(this) && Prefs.isQuarantineUpgrade(this)) {
            extensionModeStatus.setText("扩展模式-完全模式");
        } else {
            extensionModeStatus.setText("扩展模式-基础防护");
        }
    }

    private void refreshThresholdValue() {
        if (thresholdValue == null) return;
        thresholdValue.setText(Prefs.isStrict(this) ? "严格 · 4" : "日常 · 7");
    }

    private void toast(boolean enabled, String label) {
        Toast.makeText(this, (enabled ? "已启用" : "已停用") + label, Toast.LENGTH_SHORT).show();
    }

    /** 处置方式：默认冻结（按可用通道自动选 Shizuku 或 Dhizuku）。 */
    private void bindDisposal() {
        final RadioGroup group = findViewById(R.id.disposal_group);
        group.check(disposalRadioId(Prefs.getDisposalMode(this)));
        group.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup radioGroup, int checkedId) {
                String mode = disposalModeOf(checkedId);
                if (mode.equals(Prefs.getDisposalMode(SettingsActivity.this))) return;
                Prefs.setDisposalMode(SettingsActivity.this, mode);
                Toast.makeText(SettingsActivity.this,
                        "处置方式：" + Prefs.describeDisposalMode(mode), Toast.LENGTH_LONG).show();
            }
        });
    }

    private int disposalRadioId(String mode) {
        switch (mode) {
            case Prefs.DISPOSAL_DO_DELETE:
                return R.id.disposal_do_delete;
            case Prefs.DISPOSAL_SHIZUKU_DELETE:
                return R.id.disposal_shizuku_delete;
            case Prefs.DISPOSAL_SHIZUKU_FREEZE:
                return R.id.disposal_shizuku_freeze;
            case Prefs.DISPOSAL_REVOKE_ONLY:
                return R.id.disposal_revoke_only;
            case Prefs.DISPOSAL_DHIZUKU_FREEZE:
            default:
                return R.id.disposal_dhizuku_freeze;
        }
    }

    private String disposalModeOf(int radioId) {
        if (radioId == R.id.disposal_do_delete) return Prefs.DISPOSAL_DO_DELETE;
        if (radioId == R.id.disposal_shizuku_delete) return Prefs.DISPOSAL_SHIZUKU_DELETE;
        if (radioId == R.id.disposal_shizuku_freeze) return Prefs.DISPOSAL_SHIZUKU_FREEZE;
        if (radioId == R.id.disposal_revoke_only) return Prefs.DISPOSAL_REVOKE_ONLY;
        return Prefs.DISPOSAL_DHIZUKU_FREEZE;
    }

    /** 紧急介入触发键位：预设单选（默认 音量加→音量减→音量加，可在此更改）。 */
    private void bindVolumeTrigger() {
        final android.widget.Button btn = findViewById(R.id.volume_trigger_btn);
        refreshVolumeTriggerLabel(btn);
        final String[] values = {"UDU", "DDD", "DUD", "UUU"};
        final String[] labels = {
                Prefs.describeVolumeTrigger("UDU") + "（默认）",
                Prefs.describeVolumeTrigger("DDD"),
                Prefs.describeVolumeTrigger("DUD"),
                Prefs.describeVolumeTrigger("UUU"),
        };
        btn.setOnClickListener(new android.view.View.OnClickListener() {
            @Override
            public void onClick(android.view.View v) {
                int cur = java.util.Arrays.asList(values)
                        .indexOf(Prefs.getVolumeTrigger(SettingsActivity.this));
                new android.app.AlertDialog.Builder(SettingsActivity.this)
                        .setTitle("紧急介入触发键位（1.2 秒内按完）")
                        .setSingleChoiceItems(labels, cur,
                                new android.content.DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(android.content.DialogInterface d, int which) {
                                        Prefs.setVolumeTrigger(SettingsActivity.this, values[which]);
                                        refreshVolumeTriggerLabel(btn);
                                        d.dismiss();
                                    }
                                })
                        .setNegativeButton("取消", null)
                        .show();
            }
        });
    }

    private void refreshVolumeTriggerLabel(android.widget.Button btn) {
        btn.setText("触发键位：" + Prefs.describeVolumeTrigger(Prefs.getVolumeTrigger(this)));
    }

    /** 音量压制阈值：紧急介入面板打开期间，超过阈值的音量立即压回（默认 5%）。 */
    private void bindVolumeCap() {
        final android.widget.Button btn = findViewById(R.id.volume_cap_btn);
        refreshVolumeCapLabel(btn);
        final int[] values = {0, 5, 10, 15, 20, 30};
        final String[] labels = {"0%（等同静音）", "5%（默认）", "10%", "15%", "20%", "30%"};
        btn.setOnClickListener(new android.view.View.OnClickListener() {
            @Override
            public void onClick(android.view.View v) {
                int cur = 0;
                for (int i = 0; i < values.length; i++) {
                    if (values[i] == Prefs.getVolumeCap(SettingsActivity.this)) cur = i;
                }
                new android.app.AlertDialog.Builder(SettingsActivity.this)
                        .setTitle("音量压制阈值")
                        .setSingleChoiceItems(labels, cur,
                                new android.content.DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(android.content.DialogInterface d, int which) {
                                        Prefs.setVolumeCap(SettingsActivity.this, values[which]);
                                        refreshVolumeCapLabel(btn);
                                        d.dismiss();
                                    }
                                })
                        .setNegativeButton("取消", null)
                        .show();
            }
        });
    }

    private void refreshVolumeCapLabel(android.widget.Button btn) {
        btn.setText("音量压制阈值：" + Prefs.getVolumeCap(this) + "%");
    }

    /**
     * 阈值管理：只调整判定阈值（日常 7 / 严格 4），不改变处置动作。
     * UI 上不再作为「模式」出现，模式固定为基础模式（继承原日常逻辑）。
     */
    private void bindThresholdManage() {
        android.view.View row = findViewById(R.id.threshold_manage_row);
        row.setOnClickListener(new android.view.View.OnClickListener() {
            @Override
            public void onClick(android.view.View v) {
                showThresholdDialog();
            }
        });
        refreshThresholdValue();
    }

    private void showThresholdDialog() {
        final String[] items = {"日常模式（阈值 7，推荐）", "严格模式（阈值 4，灵敏）"};
        int checked = Prefs.isStrict(this) ? 1 : 0;
        new android.app.AlertDialog.Builder(this)
                .setTitle("阈值管理")
                .setMessage("只调整判定阈值，不改变处置动作。")
                .setSingleChoiceItems(items, checked, new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        String mode = which == 1 ? Prefs.MODE_STRICT : Prefs.MODE_DAILY;
                        if (!mode.equals(Prefs.getMode(SettingsActivity.this))) {
                            Prefs.setMode(SettingsActivity.this, mode);
                            // 阈值随模式变化，灰名单（OCR 监控盯梢范围）立即失效重算
                            AutoGrantService.invalidateGrayCache();
                        }
                        refreshThresholdValue();
                        d.dismiss();
                        Toast.makeText(SettingsActivity.this,
                                which == 1 ? "阈值已调整为严格（4）" : "阈值已调整为日常（7）",
                                Toast.LENGTH_SHORT).show();
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }
}
