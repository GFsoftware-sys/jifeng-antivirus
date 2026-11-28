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
        return !isInstalled(c, DHIZUKU_PACKAGE);
    }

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
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        scroll.addView(root);

        TextView title = new TextView(this);
        title.setText("配置防护步骤");
        title.setTextSize(22);
        title.setTypeface(null, Typeface.BOLD);
        title.setPadding(0, pad, 0, pad / 2);
        root.addView(title);

        TextView desc = new TextView(this);
        desc.setText("疾风已内置 Stellar 特权服务端，不再需要安装 Shizuku。\n"
                + "按下面顺序完成配置即可获得完整防护能力：\n"
                + "① 激活设备管理员（防卸载）\n"
                + "② 无线调试配对（通知栏输入 6 位配对码）\n"
                + "③ 开启无障碍、悬浮窗、忽略电池优化\n"
                + "④（可选）在权限中心申请内置设备所有者（冻结/断权/防卸载统一走它）\n"
                + "内置模式下特权授权由服务端自动授予，无需手动点允许。");
        desc.setTextSize(14);
        desc.setPadding(0, 0, 0, pad);
        root.addView(desc);

        root.addView(statusLine("设备管理员防卸载（第 1 步，手动激活）", DhizukuGuard.isProtected(this)));
        root.addView(statusLine("内置 Stellar 特权服务已随 APK 打包", true));
        root.addView(statusLine("内置特权服务运行中（第 2 步，需无线调试配对启动）", shizukuRunning()));
        root.addView(statusLine("内置特权已授权疾风（内置模式自动授予）", shizukuReady(this)));
        root.addView(statusLine("无障碍服务（第 3 步，锁机病毒覆盖窗检测前提）", accessibilityEnabled()));
        root.addView(statusLine("悬浮窗权限（第 3 步，防御介入覆盖层）", overlayGranted()));
        root.addView(statusLine("忽略电池优化（第 3 步，防护服务后台常驻）", batteryIgnored()));
        root.addView(statusLine("内置设备所有者（可选增强：冻结/断权/防卸载）",
                DhizukuGuard.isSelfDeviceOwner(this)));

        Button pcBtn = new Button(this);
        pcBtn.setBackgroundResource(R.drawable.bg_glass_button);
        pcBtn.setTextColor(0xFFFFFFFF);
        pcBtn.setText("打开权限中心（逐项查看授权状态）");
        pcBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(SetupGuideActivity.this, PermissionCenterActivity.class));
            }
        });
        LinearLayout.LayoutParams pclp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        pclp.topMargin = pad;
        pcBtn.setLayoutParams(pclp);
        root.addView(pcBtn);

        if (!ShieldAdminReceiver.isActive(this)) {
            Button adminBtn = new Button(this);
            adminBtn.setBackgroundResource(R.drawable.bg_glass_button);
            adminBtn.setTextColor(0xFFFFFFFF);
            adminBtn.setText("① 手动激活设备管理员（防卸载）");
            adminBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    ShieldAdminReceiver.requestActivate(SetupGuideActivity.this);
                }
            });
            LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            alp.topMargin = pad;
            adminBtn.setLayoutParams(alp);
            root.addView(adminBtn);
        } else if (!ShieldAdminReceiver.isUninstallBlocked(this)) {
            Button reapplyBtn = new Button(this);
            reapplyBtn.setBackgroundResource(R.drawable.bg_glass_button);
            reapplyBtn.setTextColor(0xFFFFFFFF);
            reapplyBtn.setText("重新应用防卸载封锁");
            reapplyBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    DhizukuGuard.applyNow(SetupGuideActivity.this,
                            new DhizukuGuard.ResultListener() {
                                @Override
                                public void onResult(boolean ok, String message) {
                                    Toast.makeText(SetupGuideActivity.this, message,
                                            Toast.LENGTH_LONG).show();
                                    refresh();
                                }
                            });
                }
            });
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            rlp.topMargin = pad;
            reapplyBtn.setLayoutParams(rlp);
            root.addView(reapplyBtn);
        }

        // 内置 Stellar 第 2 步：无线调试配对（类 Shizuku），ADB 命令仅作备用。
        if (!shizukuRunning()) {
            Button pairBtn = new Button(this);
            pairBtn.setBackgroundResource(R.drawable.bg_glass_button);
            pairBtn.setTextColor(0xFFFFFFFF);
            pairBtn.setText("② 无线调试配对（通知栏输入配对码）");
            pairBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(
                            Manifest.permission.POST_NOTIFICATIONS)
                            != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                        requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},
                                REQ_NOTIFICATION);
                        return;
                    }
                    StellarWirelessSetup.showPairDialog(SetupGuideActivity.this);
                }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.topMargin = pad;
            pairBtn.setLayoutParams(lp);
            root.addView(pairBtn);

            Button startBtn = new Button(this);
            startBtn.setBackgroundResource(R.drawable.bg_glass_button);
            startBtn.setTextColor(0xFFFFFFFF);
            startBtn.setText("② 备用：复制 ADB 启动命令");
            startBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    String starter = getApplicationInfo().nativeLibraryDir + "/libstellar.so";
                    String cmd = "adb shell " + starter + " --apk="
                            + getApplicationInfo().sourceDir;
                    try {
                        android.content.ClipboardManager cm =
                                (android.content.ClipboardManager)
                                        getSystemService(CLIPBOARD_SERVICE);
                        if (cm != null) {
                            cm.setPrimaryClip(android.content.ClipData.newPlainText(
                                    "内置 Stellar starter", cmd));
                        }
                        Toast.makeText(SetupGuideActivity.this,
                                "已复制，连接 ADB 执行一次即可：\n" + cmd,
                                Toast.LENGTH_LONG).show();
                    } catch (Exception e) {
                        Toast.makeText(SetupGuideActivity.this, cmd, Toast.LENGTH_LONG).show();
                    }
                }
            });
            LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp2.topMargin = pad / 2;
            startBtn.setLayoutParams(lp2);
            root.addView(startBtn);

            // 雷电/夜神等模拟器：本机 ADB 5555 直接启动，不需要无线调试配对
            Button localAdbBtn = new Button(this);
            localAdbBtn.setBackgroundResource(R.drawable.bg_glass_button);
            localAdbBtn.setTextColor(0xFFFFFFFF);
            localAdbBtn.setText("② 本机 ADB 5555 一键启动");
            localAdbBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    StellarWirelessSetup.startLocalAdb(SetupGuideActivity.this);
                }
            });
            LinearLayout.LayoutParams lp3 = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp3.topMargin = pad / 2;
            localAdbBtn.setLayoutParams(lp3);
            root.addView(localAdbBtn);
        } else if (!shizukuReady(this)) {
            Button szReqBtn = new Button(this);
            szReqBtn.setBackgroundResource(R.drawable.bg_glass_button);
            szReqBtn.setTextColor(0xFFFFFFFF);
            szReqBtn.setText("② 请求内置特权授权（内置模式通常无需手动）");
            szReqBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    requestShizukuPermission();
                }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.topMargin = pad;
            szReqBtn.setLayoutParams(lp);
            root.addView(szReqBtn);
        }

        if (!accessibilityEnabled()) {
            Button a11yBtn = new Button(this);
            a11yBtn.setBackgroundResource(R.drawable.bg_glass_button);
            a11yBtn.setTextColor(0xFFFFFFFF);
            a11yBtn.setText("③ 去开启无障碍服务");
            a11yBtn.setOnClickListener(new View.OnClickListener() {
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
            });
            LinearLayout.LayoutParams lp3 = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp3.topMargin = pad / 2;
            a11yBtn.setLayoutParams(lp3);
            root.addView(a11yBtn);
        }

        if (!overlayGranted()) {
            Button overlayBtn = new Button(this);
            overlayBtn.setBackgroundResource(R.drawable.bg_glass_button);
            overlayBtn.setTextColor(0xFFFFFFFF);
            overlayBtn.setText("③ 去授权悬浮窗");
            overlayBtn.setOnClickListener(new View.OnClickListener() {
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
            });
            LinearLayout.LayoutParams lp4 = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp4.topMargin = pad / 2;
            overlayBtn.setLayoutParams(lp4);
            root.addView(overlayBtn);
        }

        if (!batteryIgnored()) {
            // 直接弹系统"允许忽略电池优化"确认框，用户手动点允许即完成；
            // 设备管理员无法自动代授此项（两者是独立机制）。
            Button batteryBtn = new Button(this);
            batteryBtn.setBackgroundResource(R.drawable.bg_glass_button);
            batteryBtn.setTextColor(0xFFFFFFFF);
            batteryBtn.setText("③ 去开启忽略电池优化");
            batteryBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    try {
                        startActivity(new Intent(
                                android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                Uri.parse("package:" + getPackageName())));
                        Prefs.addLog(SetupGuideActivity.this, "已引导用户开启忽略电池优化（后台常驻）");
                    } catch (ActivityNotFoundException e) {
                        // 个别 ROM 禁用该入口：兜底跳电池优化总列表页手动找疾风
                        try {
                            startActivity(new Intent(
                                    android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                        } catch (ActivityNotFoundException e2) {
                            Toast.makeText(SetupGuideActivity.this,
                                    "无法打开电池优化设置", Toast.LENGTH_SHORT).show();
                        }
                    }
                }
            });
            LinearLayout.LayoutParams lp5 = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp5.topMargin = pad / 2;
            batteryBtn.setLayoutParams(lp5);
            root.addView(batteryBtn);
        }

        // 第 4 步（可选）：内置设备所有者（冻结/断权/防卸载）
        Button doBtn = new Button(this);
        doBtn.setBackgroundResource(R.drawable.bg_glass_button);
        doBtn.setTextColor(0xFFFFFFFF);
        doBtn.setText("④ 申请内置设备所有者（可选增强）");
        doBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(SetupGuideActivity.this, PermissionCenterActivity.class));
            }
        });
        LinearLayout.LayoutParams lpDo = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lpDo.topMargin = pad;
        doBtn.setLayoutParams(lpDo);
        root.addView(doBtn);

        TextView hint = new TextView(this);
        hint.setText("提示：\n"
                + "· 支持本机 ADB 5555 的设备用「本机 ADB 5555 一键启动」，不需要无线调试配对。\n"
                + "· 真机用无线调试配对；每次开机后需重新启动一次特权服务。\n"
                + "· 内置设备所有者属于可选增强，未申请不影响内置特权的主要防护能力。\n"
                + "· 配置完成后按返回键回到主界面即可继续。");
        hint.setTextSize(13);
        hint.setTextColor(0x99000000);
        hint.setPadding(0, pad * 2, 0, 0);
        root.addView(hint);

        return scroll;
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
            setContentView(buildUi());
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