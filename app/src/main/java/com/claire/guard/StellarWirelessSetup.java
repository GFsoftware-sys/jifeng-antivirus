package com.claire.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.os.Build;
import android.provider.Settings;
import android.text.InputType;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import roro.stellar.manager.StellarSettings;
import roro.stellar.manager.adb.AdbPairingService;

/**
 * 无线调试配对入口（类 Shizuku 的免数据线启动方式）。
 *
 * 流程：开发者选项 → 无线调试 →「使用配对码配对设备」→ 本应用前台搜索配对服务 →
 * 通知栏点「输入配对码」填 6 位码 → AdbPairingService 自动配对、授权
 * WRITE_SECURE_SETTINGS 并用 ADB 执行 starter 启动内置 Stellar 服务。
 */
public final class StellarWirelessSetup {

    /** 配对结果广播（AdbPairingService 发出，权限中心监听刷新）。 */
    public static final String ACTION_PAIR_RESULT = "com.claire.guard.action.STELLAR_PAIR_RESULT";
    public static final String EXTRA_PAIR_SUCCESS = "success";

    private StellarWirelessSetup() {
    }

    /** 无线调试从 Android 11 (R) 开始提供。 */
    public static boolean supported() {
        return Build.VERSION.SDK_INT >= 30;
    }

    /** 是否正在搜索配对服务/配对中。 */
    public static boolean isPairing() {
        try {
            return AdbPairingService.Companion.isPairingRunning();
        } catch (Throwable e) {
            return false;
        }
    }

    /** 启动无线调试配对（前台服务 + 通知栏输入配对码）。 */
    public static void start(final Activity a) {
        if (a == null) return;
        if (!supported()) {
            Toast.makeText(a,
                    "无线调试配对需要 Android 11 及以上；请改用 ADB starter 命令",
                    Toast.LENGTH_LONG).show();
            return;
        }
        // 先说明步骤，再跳系统开发者选项：配对码/端口由系统弹窗生成，
        // App 只负责随后的 mDNS 发现与通知栏输入。不探测页面是否存在——
        // 部分 ROM（MIUI）的无线调试页不在标准 Intent 里，探测会误判导致流程中断。
        new android.app.AlertDialog.Builder(a)
                .setTitle("先在系统弹窗里配对")
                .setMessage("点「去打开」后会跳到系统开发者选项：\n\n"
                        + "1. 找到「无线调试」并开启\n"
                        + "2. 点「使用配对码配对设备」\n"
                        + "3. 记下显示的 6 位配对码\n"
                        + "4. 下拉通知栏，点「输入配对码」填入\n\n"
                        + "配对码 90 秒内有效，请连续操作。")
                .setPositiveButton("去打开", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        // 先在后台开始发现配对服务，再跳到系统页，用户点完就能直接在通知栏输入
                        beginSearch(a);
                        openWirelessDebugging(a);
                    }
                })
                .setNeutralButton("复制 ADB 命令", new android.content.DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(android.content.DialogInterface d, int which) {
                        copyStarterCommand(a);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 复制电脑端启动命令（与 Stellar 上游一致）。 */
    private static void copyStarterCommand(Activity a) {
        try {
            String starter = a.getApplicationInfo().nativeLibraryDir + "/libstellar.so";
            String cmd = "adb shell " + starter + " --apk=" + a.getApplicationInfo().sourceDir;
            android.content.ClipboardManager cm =
                    (android.content.ClipboardManager) a.getSystemService(
                            android.content.Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(android.content.ClipData.newPlainText("Stellar starter", cmd));
            }
            Toast.makeText(a, "已复制，粘到电脑终端执行一次即可", Toast.LENGTH_LONG).show();
        } catch (Throwable ignored) {
        }
    }

    /** 打开系统「无线调试」页；部分 ROM 没有该页面时退回开发者选项。 */
    private static void openWirelessDebugging(Activity a) {
        try {
            Intent i = new Intent("android.settings.ADB_WIRELESS_SETTINGS");
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            a.startActivity(i);
            return;
        } catch (Throwable ignored) {
        }
        openDeveloperSettings(a);
    }

    /** 启动配对服务（mDNS 发现 + 通知栏输入入口）。 */
    private static void beginSearch(Activity a) {
        try {
            StellarSettings.INSTANCE.initialize(a.getApplicationContext());
            a.startForegroundService(AdbPairingService.Companion.startIntent(a));
            Toast.makeText(a, "已开始搜索配对服务，请按提示在通知栏输入 6 位配对码",
                    Toast.LENGTH_LONG).show();
        } catch (Throwable e) {
            Toast.makeText(a, "启动无线调试配对失败：" + e, Toast.LENGTH_LONG).show();
        }
    }

    /** 跳转开发者选项，方便用户打开无线调试。 */
    public static void openDeveloperSettings(Activity a) {
        try {
            a.startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
        } catch (Throwable ignored) {
        }
    }

    /**
     * 配对方式选择：自动搜索（通知栏输入码，类 Shizuku）或手动填端口 + 6 位码。
     * 手动路径不依赖 mDNS，模拟器/ROM 上 mDNS 搜不到时也能配对。
     */
    public static void showPairDialog(final Activity a) {
        if (a == null) return;
        if (!supported()) {
            Toast.makeText(a, "无线调试配对需要 Android 11 及以上；请改用 ADB starter 命令",
                    Toast.LENGTH_LONG).show();
            return;
        }

        int pad = (int) (a.getResources().getDisplayMetrics().density * 16);
        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(pad, pad / 2, pad, 0);
        box.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView tip = new TextView(a);
        tip.setText("端口和配对码都在系统「使用配对码配对设备」弹窗里：\n"
                + "IP 地址和端口 172.16.1.4:40113 → 端口只填冒号后的 40113");
        tip.setTextSize(12);
        box.addView(tip);

        final EditText portInput = new EditText(a);
        portInput.setHint("配对端口，例如 40113");
        portInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        box.addView(portInput);

        final EditText codeInput = new EditText(a);
        codeInput.setHint("6 位配对码，例如 343879");
        codeInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        box.addView(codeInput);

        new AlertDialog.Builder(a)
                .setTitle("无线调试配对")
                .setView(box)
                .setPositiveButton("用这组端口/码配对", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        int port;
                        try {
                            port = Integer.parseInt(portInput.getText().toString().trim());
                        } catch (Exception e) {
                            Toast.makeText(a, "端口格式不对，请填冒号后的数字", Toast.LENGTH_LONG).show();
                            return;
                        }
                        String code = codeInput.getText().toString().trim();
                        if (code.length() != 6) {
                            Toast.makeText(a, "配对码应为 6 位数字", Toast.LENGTH_LONG).show();
                            return;
                        }
                        startWithCode(a, port, code);
                    }
                })
                .setNeutralButton("自动搜索（通知栏输入码）", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        start(a);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 用系统配对弹窗里的端口 + 6 位码直接配对。 */
    public static void startWithCode(Activity a, int port, String code) {
        if (a == null) return;
        if (port < 1 || port > 65535 || code == null || code.isEmpty()) {
            Toast.makeText(a, "端口或配对码无效", Toast.LENGTH_LONG).show();
            return;
        }
        try {
            StellarSettings.INSTANCE.initialize(a.getApplicationContext());
            a.startForegroundService(
                    AdbPairingService.Companion.pairWithCodeIntent(a, port, code));
            Toast.makeText(a, "已提交配对（端口 " + port + "），成功后会自动启动内置特权",
                    Toast.LENGTH_LONG).show();
        } catch (Throwable e) {
            Toast.makeText(a, "提交配对失败：" + e, Toast.LENGTH_LONG).show();
        }
    }

    /**
     * 雷电/夜神等模拟器本机 ADB 启动：跳过无线调试 TLS 配对，
     * 直接连 127.0.0.1:5555 执行 starter。首次会弹系统「允许 USB 调试」，点允许即可。
     */
    public static void startLocalAdb(Activity a) {
        if (a == null) return;
        try {
            StellarSettings.INSTANCE.initialize(a.getApplicationContext());
            a.startForegroundService(
                    AdbPairingService.Companion.localAdbIntent(a, 5555));
            Toast.makeText(a,
                    "正在连接本机 ADB 5555；若弹出「允许 USB 调试」请点允许，随后会自动启动内置特权",
                    Toast.LENGTH_LONG).show();
        } catch (Throwable e) {
            Toast.makeText(a, "本机 ADB 启动失败：" + e, Toast.LENGTH_LONG).show();
        }
    }
}
