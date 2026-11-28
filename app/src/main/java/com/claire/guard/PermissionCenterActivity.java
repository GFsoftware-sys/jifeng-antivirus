package com.claire.guard;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.PowerManager;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.rosan.dhizuku.api.Dhizuku;
import com.rosan.dhizuku.api.DhizukuRequestPermissionListener;

import roro.stellar.Stellar;

/**
 * 权限中心：一页看全部授权状态，未授权的项右侧直接给「去授权 / 允许」。
 *  - 系统原生弹窗能完成的（通知、忽略电池优化、设备管理员、Shizuku、Dhizuku、
 *    录屏）直接在本页发起，不再跳设置页；
 *  - 只能跳系统页面的（无障碍、悬浮窗、未知来源安装）给跳转链接；
 *  - WRITE_SECURE_SETTINGS 只能靠 ADB 授权，提供一键复制命令。
 */
public class PermissionCenterActivity extends Activity {

    private static final int REQ_NOTIFICATION = 1201;
    private static final int REQ_SHIZUKU = 1202;

    /** 通知权限刚授予时是否继续启动无线调试配对。 */
    private boolean pendingPairAfterNotification;

    /** 无线调试配对/启动结果广播：收到后刷新「是否响应」。 */
    private final BroadcastReceiver pairResultReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            boolean ok = intent != null
                    && intent.getBooleanExtra(StellarWirelessSetup.EXTRA_PAIR_SUCCESS, false);
            setContentView(buildUi());
            Toast.makeText(PermissionCenterActivity.this,
                    ok ? "配对完成，内置特权已启动并响应"
                            : "配对完成，但内置特权未响应，请重试或改用 ADB 命令",
                    Toast.LENGTH_LONG).show();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
        IntentFilter filter = new IntentFilter(StellarWirelessSetup.ACTION_PAIR_RESULT);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(pairResultReceiver, filter, RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(pairResultReceiver, filter);
        }
    }

    @Override
    protected void onDestroy() {
        try {
            unregisterReceiver(pairResultReceiver);
        } catch (Exception ignored) {
        }
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 刚获「所有文件访问」：补放真实目录蜜罐，不必重开防护
        if (Prefs.isFileGuard(this) && FileGuard.hasSharedStorage(this)) {
            FileGuard.deployNow(this);
        }
        // 从系统设置/授权页返回后重建状态
        setContentView(buildUi());
    }

    private View buildUi() {
        int pad = dp(16);
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);

        TextView title = new TextView(this);
        title.setText("权限中心");
        title.setTextSize(20);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(0xFFC62828);
        root.addView(title);

        TextView desc = new TextView(this);
        desc.setText("逐项查看疾风的授权状态。带「允许」的项会直接弹出系统原生对话框；"
                + "只能跳系统页面的项会打开对应设置页。");
        desc.setTextSize(12);
        desc.setTextColor(0xFF6E6E6E);
        desc.setPadding(0, dp(4), 0, dp(8));
        root.addView(desc);

        // ---------- 核心防护能力 ----------
        root.addView(section("核心防护能力"));

        addRow(root, "无障碍服务", "锁机覆盖窗检测、自动授权与无障碍保活的前提",
                a11yEnabled(), "已开启", "去开启 ›", new Runnable() {
                    @Override
                    public void run() {
                        openSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS, null, "无法打开无障碍设置");
                    }
                });

        addRow(root, "悬浮窗权限", "紧急介入覆盖层压在病毒锁机页面上方",
                Settings.canDrawOverlays(this), "已授权", "去授权 ›", new Runnable() {
                    @Override
                    public void run() {
                        openSettings(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                                Uri.parse("package:" + getPackageName()), "无法打开悬浮窗设置");
                    }
                });

        addRow(root, "通知权限", "前台防护服务常驻状态与告警提示（Android 13+）",
                notificationGranted(), "已授权", "允许 ›", new Runnable() {
                    @Override
                    public void run() {
                        if (Build.VERSION.SDK_INT >= 33) {
                            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},
                                    REQ_NOTIFICATION);
                        }
                    }
                });

        addRow(root, "忽略电池优化", "防止防护服务被省电策略冻结、后台被杀",
                batteryIgnored(), "已加入", "允许 ›", new Runnable() {
                    @Override
                    public void run() {
                        try {
                            startActivity(new Intent(
                                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                    Uri.parse("package:" + getPackageName())));
                        } catch (ActivityNotFoundException e) {
                            openSettings(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS,
                                    null, "无法打开电池优化设置");
                        }
                    }
                });

        addRow(root, "设备管理员（防卸载）", "激活后病毒无法强行停止/卸载疾风",
                ShieldAdminReceiver.isActive(this), "已激活", "激活 ›", new Runnable() {
                    @Override
                    public void run() {
                        ShieldAdminReceiver.requestActivate(PermissionCenterActivity.this);
                    }
                });

        addRow(root, "未知来源安装", "仅用于应用内更新安装包；不给权限不影响防护",
                canInstallPackages(), "已授权", "去授权 ›", new Runnable() {
                    @Override
                    public void run() {
                        openSettings(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:" + getPackageName()), "无法打开安装权限设置");
                    }
                });

        addRow(root, "所有文件访问（防勒索蜜罐）",
                "有它才能在 DCIM / Documents / Download 放真实诱饵；没有只能放应用私有目录",
                FileGuard.hasSharedStorage(this), "已授权", "去授权 ›", new Runnable() {
                    @Override
                    public void run() {
                        if (Build.VERSION.SDK_INT >= 30) {
                            openSettings(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION,
                                    null, "无法打开所有文件访问设置");
                        } else {
                            openSettings(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.parse("package:" + getPackageName()),
                                    "无法打开应用详情页");
                        }
                    }
                });

        // ---------- 处置通道 ----------
        root.addView(section("处置通道"));

        addRow(root, "内置 Stellar 特权（替代 Shizuku）",
                "冻结/强杀/吊销病毒权限的内置 shell 通道；"
                        + "未启动时点右侧开始无线调试配对（通知栏输入配对码）",
                SetupGuideActivity.shizukuReady(this), "已授权",
                shizukuActionLabel(), new Runnable() {
                    @Override
                    public void run() {
                        handleShizuku();
                    }
                });

        addRow(root, "ADB starter 命令（备用）",
                "无线调试不可用（Android 10 及以下或 ROM 限制）时，连接电脑执行一次",
                false, "", "复制命令 ›", new Runnable() {
                    @Override
                    public void run() {
                        copyStarterCommand();
                    }
                });

        addRow(root, "本机 ADB 5555 一键启动",
                "跳过无线调试配对，直接使用设备自带的 ADB 5555 端口；首次需在系统弹窗点「允许 USB 调试」",
                false, "", "一键启动 ›", new Runnable() {
                    @Override
                    public void run() {
                        StellarWirelessSetup.startLocalAdb(PermissionCenterActivity.this);
                    }
                });

        // ---------- 设备所有者 ----------
        boolean doActive = isSelfDeviceOwner();
        boolean doBlocked = ShieldAdminReceiver.isUninstallBlocked(this);
        addRow(root, "设备所有者（免 root 最高权限）",
                "通过扩展模式插件执行 dpm set-device-owner；冻结、断权、强删、防卸载统一走内置 DO。"
                        + "仅未登录账号、未设置过设备所有者的设备才可能成功",
                doActive, doActive
                        ? (doBlocked ? "已激活 · 卸载已封锁" : "已激活 · 防卸载未生效")
                        : "未激活",
                "通过插件申请 ›", new Runnable() {
                    @Override
                    public void run() {
                        requestDeviceOwner();
                    }
                });

        addRow(root, "WRITE_SECURE_SETTINGS（可选加速）",
                "有它时无障碍保活毫秒级直接写回；没有也能靠 Shizuku 兜底",
                AccessibilityShield.hasWrite(this), "已授权", "复制 ADB 命令 ›", new Runnable() {
                    @Override
                    public void run() {
                        copyAdbGrant();
                    }
                });

        // ---------- 采集授权 ----------
        root.addView(section("屏幕采集"));

        addRow(root, "录屏授权（OCR 锁机识别）",
                "识别位图文字锁机页；未授权时覆盖窗检测仍然工作",
                Prefs.isOcr(this) && OcrCaptureService.isRunning(), "运行中",
                !Prefs.isOcr(this) ? "未启用（不影响覆盖窗）" : "去授权 ›", new Runnable() {
                    @Override
                    public void run() {
                        if (Prefs.isOcr(PermissionCenterActivity.this)) {
                            startActivity(new Intent(PermissionCenterActivity.this,
                                    OcrConsentActivity.class));
                        }
                    }
                });

        return scroll;
    }

    /** 疾风自己是否已是设备所有者（同时校验管理员在位与设备主人组件）。 */
    private boolean isSelfDeviceOwner() {
        return DhizukuGuard.isSelfDeviceOwner(this);
    }

    /** 通过 AxManager 插件的 shell 终端申请设备所有者，结果弹窗反馈。 */
    private void requestDeviceOwner() {
        if (isSelfDeviceOwner()) {
            Toast.makeText(this, "疾风已经是设备所有者", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!AxeronBridge.isPluginActive(this)) {
            Toast.makeText(this, "请先在主界面启用扩展模式并装好 AxManager 插件",
                    Toast.LENGTH_LONG).show();
            return;
        }
        Toast.makeText(this, "正在通过插件申请设备所有者…", Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String result =
                        AxeronBridge.requestDeviceOwner(PermissionCenterActivity.this);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        boolean claimed = result.startsWith("OK");
                        // 不信任插件的返回值：必须由系统确认疾风真的是设备所有者
                        boolean ok = claimed && isSelfDeviceOwner();
                        if (ok) {
                            ShieldAdminReceiver.setUninstallBlocked(PermissionCenterActivity.this, true);
                        }
                        boolean blocked = ShieldAdminReceiver.isUninstallBlocked(
                                PermissionCenterActivity.this);
                        android.app.AlertDialog.Builder builder =
                                new android.app.AlertDialog.Builder(PermissionCenterActivity.this);
                        if (ok) {
                            builder.setTitle(blocked ? "设备所有者已激活，卸载已封锁"
                                            : "设备所有者已激活，但防卸载未生效")
                                    .setMessage("疾风现在是设备所有者（已通过系统确认）。\n\n"
                                            + (blocked
                                            ? "pm uninstall / pm disable-user / dpm remove-active-admin / pm clear 均会被系统拒绝。"
                                            : "当前 ROM 拒绝 setUninstallBlocked，卸载前仍需先停用设备管理员。")
                                            + "\n\n冻结、隐藏、断权、强删会自动走疾风自己的"
                                            + "内置设备所有者通道。");
                        } else {
                            String head = claimed
                                    ? "插件返回成功，但系统未确认疾风是设备所有者。\n"
                                    + "请检查是否已有其他设备所有者，或设备是否登录了账号。\n\n"
                                    : result + "\n\n";
                            builder.setTitle("申请失败")
                                    .setMessage(head
                                            + "常见原因：\n"
                                            + "1. 设备已有登录账号或配置过工作资料\n"
                                            + "2. 设备已存在设备所有者（例如 Dhizuku）\n"
                                            + "3. 定制 ROM 禁止 adb 设置设备所有者\n\n"
                                            + "恢复出厂后的新设备成功率最高。");
                        }
                        builder.setPositiveButton("好", null).show();
                        if (ok) setContentView(buildUi());
                    }
                });
            }
        }).start();
    }

    private void addRow(LinearLayout root, String name, String desc, boolean ok,
                        String okText, String actionText, final Runnable action) {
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

        TextView state = new TextView(this);
        state.setTextSize(12);
        state.setPadding(dp(8), dp(5), 0, dp(5));
        if (ok) {
            state.setText("✔ " + okText);
            state.setTextColor(getResources().getColor(R.color.status_on, getTheme()));
        } else {
            state.setText(actionText);
            state.setTextColor(0xFFC62828);
            if (action != null && actionText.contains("›")) {
                state.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        action.run();
                    }
                });
            }
        }
        card.addView(state);
        root.addView(card);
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

    private boolean a11yEnabled() {
        try {
            String list = Settings.Secure.getString(getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            int master = Settings.Secure.getInt(getContentResolver(),
                    Settings.Secure.ACCESSIBILITY_ENABLED, 0);
            String self = new ComponentName(this, AutoGrantService.class).flattenToString();
            return master == 1 && list != null && list.contains(self);
        } catch (Exception e) {
            return false;
        }
    }

    private boolean notificationGranted() {
        if (Build.VERSION.SDK_INT < 33) return true;
        return checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED;
    }

    private boolean batteryIgnored() {
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        } catch (Exception e) {
            return false;
        }
    }

    private boolean canInstallPackages() {
        try {
            return Build.VERSION.SDK_INT < 26 || getPackageManager().canRequestPackageInstalls();
        } catch (Exception e) {
            return false;
        }
    }

    private String shizukuActionLabel() {
        if (SetupGuideActivity.shizukuRunning()) return "请求授权 ›";
        if (StellarWirelessSetup.isPairing()) return "配对中…";
        return "无线调试配对 ›";
    }

    private String dhizukuActionLabel() {
        if (!SetupGuideActivity.isInstalled(this, SetupGuideActivity.DHIZUKU_PACKAGE)) {
            return "下载 Dhizuku ›";
        }
        return "请求授权 ›";
    }

    private void handleShizuku() {
        if (SetupGuideActivity.shizukuRunning()) {
            try {
                Stellar.INSTANCE.requestPermission("stellar", REQ_SHIZUKU);
            } catch (Exception e) {
                Toast.makeText(this, "发起内置特权授权失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
            }
            return;
        }
        // 通知栏输入配对码依赖通知权限：Android 13+ 先补授权，再继续配对
        if (Build.VERSION.SDK_INT >= 33 && !notificationGranted()) {
            pendingPairAfterNotification = true;
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIFICATION);
            return;
        }
        StellarWirelessSetup.showPairDialog(this);
    }

    /** 备用通道：复制 ADB starter 命令。 */
    private void copyStarterCommand() {
        String starter = getApplicationInfo().nativeLibraryDir + "/libstellar.so";
        // 与 Stellar 上游完全一致的一条命令：不需要配对、不依赖 mDNS，
        // 电脑执行一次即可把内置特权服务拉起来
        String cmd = "adb shell " + starter + " --apk=" + getApplicationInfo().sourceDir;
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("内置 Stellar starter", cmd));
            }
            Toast.makeText(this, "已复制。把它粘到电脑终端执行一次即可", Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, cmd, Toast.LENGTH_LONG).show();
        }
    }

    private void handleDhizuku() {
        if (!SetupGuideActivity.isInstalled(this, SetupGuideActivity.DHIZUKU_PACKAGE)) {
            openUrl(SetupGuideActivity.DHIZUKU_URL);
            return;
        }
        try {
            if (!Dhizuku.init(this)) {
                Toast.makeText(this, "Dhizuku 未激活，请先打开 Dhizuku 完成激活",
                        Toast.LENGTH_LONG).show();
                openApp(SetupGuideActivity.DHIZUKU_PACKAGE);
                return;
            }
        } catch (Exception e) {
            Toast.makeText(this, "Dhizuku 不可用：" + e.getMessage(), Toast.LENGTH_LONG).show();
            return;
        }
        Dhizuku.requestPermission(new DhizukuRequestPermissionListener() {
            @Override
            public void onRequestPermission(final int grantResult) {
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isFinishing() || isDestroyed()) return;
                        setContentView(buildUi());
                        Toast.makeText(PermissionCenterActivity.this,
                                GrantResultText(grantResult, "Dhizuku"),
                                Toast.LENGTH_LONG).show();
                    }
                });
            }
        });
    }

    private String GrantResultText(int grantResult, String channel) {
        return grantResult == PackageManager.PERMISSION_GRANTED
                ? channel + " 授权成功" : channel + " 授权被拒绝";
    }

    private void copyAdbGrant() {
        String cmd = "adb shell pm grant " + getPackageName()
                + " android.permission.WRITE_SECURE_SETTINGS";
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("疾风 ADB 授权命令", cmd));
            }
            Toast.makeText(this, "已复制，连接电脑执行一次即可：\n" + cmd, Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, cmd, Toast.LENGTH_LONG).show();
        }
    }

    private void openSettings(String action, Uri data, String failMsg) {
        try {
            Intent i = new Intent(action);
            if (data != null) i.setData(data);
            startActivity(i);
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, failMsg, Toast.LENGTH_LONG).show();
        }
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "无法打开下载页面", Toast.LENGTH_SHORT).show();
        }
    }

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

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        boolean granted = grantResults != null && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED;
        if (requestCode == REQ_NOTIFICATION) {
            setContentView(buildUi());
            if (granted && pendingPairAfterNotification) {
                pendingPairAfterNotification = false;
                StellarWirelessSetup.start(this);
                return;
            }
            pendingPairAfterNotification = false;
            Toast.makeText(this, granted ? "通知权限已授权" : "通知权限被拒绝",
                    Toast.LENGTH_SHORT).show();
        } else if (requestCode == REQ_SHIZUKU) {
            setContentView(buildUi());
            Toast.makeText(this, granted ? "内置特权授权成功" : "内置特权授权被拒绝",
                    Toast.LENGTH_SHORT).show();
        }
    }

    private int dp(int v) {
        return (int) (getResources().getDisplayMetrics().density * v);
    }
}
