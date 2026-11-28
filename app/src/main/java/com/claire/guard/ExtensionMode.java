package com.claire.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;

import androidx.core.content.FileProvider;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * 扩展模式：把内置的 AxManager（Axeron Manager）插件导出到内部存储根目录，
 * 已安装 AxManager 时直接拉起安装，未安装时跳转官方下载页。
 *
 * <p>插件是一个类 Magisk 的 ZIP（module.prop + service.sh + guard.sh），
 * 由 AxManager 以 shell 权限随服务启动，提供开机自启、进程保活、
 * 无障碍守护与系统核心应用恢复。</p>
 */
public final class ExtensionMode {

    /** AxManager（Axeron Manager）包名。 */
    private static final String PKG_AXMANAGER = "frb.axeron.manager";
    private static final String ASSET_NAME = "jifeng_guard.zip";
    private static final String EXPORT_NAME = "疾风防护增强.zip";
    private static final String DOWNLOAD_URL = "https://axmanager.app/zh/download";
    private static final String FILE_PROVIDER_SUFFIX = ".fileprovider";

    private ExtensionMode() {
    }

    public static boolean isAxManagerInstalled(Context context) {
        try {
            context.getPackageManager().getPackageInfo(PKG_AXMANAGER, 0);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 入口：检测 → 导出 → 提示 → 打开插件。 */
    public static void launch(Activity activity) {
        if (!isAxManagerInstalled(activity)) {
            showNotInstalled(activity);
            return;
        }
        if (!hasAllFilesAccess(activity)) {
            showStorageBlocked(activity);
            return;
        }
        File saved = exportModule(activity);
        if (saved == null) {
            showStorageBlocked(activity);
            return;
        }
        // 插件启用后即可按黑名单自动封堵新装应用，这里先把快照同步过去
        AxeronBridge.syncBlacklist(activity);
        showReady(activity, saved);
    }

    private static boolean hasAllFilesAccess(Context context) {
        if (Build.VERSION.SDK_INT < 30) return true;
        try {
            return Environment.isExternalStorageManager();
        } catch (Throwable t) {
            return false;
        }
    }

    private static File exportModule(Context context) {
        File dir = Environment.getExternalStorageDirectory();
        if (dir == null) return null;
        File out = new File(dir, EXPORT_NAME);
        try (InputStream in = context.getAssets().open(ASSET_NAME);
             OutputStream os = new FileOutputStream(out)) {
            byte[] buffer = new byte[8192];
            int len;
            while ((len = in.read(buffer)) > 0) {
                os.write(buffer, 0, len);
            }
            os.flush();
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    private static void showReady(final Activity activity, final File saved) {
        new AlertDialog.Builder(activity)
                .setTitle("扩展模式 · 插件已导出")
                .setMessage("插件已保存到：\n" + saved.getAbsolutePath()
                        + "\n\n在 AxManager 中：\n"
                        + "1. 打开底部「插件」页\n"
                        + "2. 点「从文件安装」并选择上面的 ZIP\n"
                        + "3. 启用「疾风防护增强」并启动服务\n\n"
                        + "启用后与疾风本体互补：\n"
                        + "· 疾风（Shizuku/Dhizuku）：强删、隐藏、防卸载，负责当下这一刀\n"
                        + "· 插件（常驻 shell）：disable-user 持久压制、开机恢复、"
                        + "新装拦截、无障碍守护，疾风被杀也继续执行\n\n"
                        + "插件已更新时请重新安装后覆盖。")
                .setPositiveButton("立即安装", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        openModule(activity, saved);
                    }
                })
                .setNeutralButton("打开 AxManager", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        openAxManager(activity);
                    }
                })
                .setNegativeButton("稍后", null)
                .show();
    }

    private static void showNotInstalled(final Activity activity) {
        new AlertDialog.Builder(activity)
                .setTitle("未检测到 AxManager")
                .setMessage("扩展模式依赖 AxManager（Axeron Manager）运行。\n\n"
                        + "它通过无线调试启动一个 shell 权限服务，无需 Root，"
                        + "可加载类似 Magisk 的 ZIP 插件。安装并启动服务后，"
                        + "再次点击「扩展模式」即可导出插件并引导启用。")
                .setPositiveButton("前往下载页", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        openUrl(activity, DOWNLOAD_URL);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private static void showStorageBlocked(final Activity activity) {
        new AlertDialog.Builder(activity)
                .setTitle("需要文件访问权限")
                .setMessage("导出插件需要写入内部存储根目录，请在设置中允许「所有文件访问」。")
                .setPositiveButton("去设置", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        openAllFilesSettings(activity);
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    /** 用 content:// 打开插件 ZIP，让 AxManager（或文件管理器）接管安装。 */
    private static void openModule(final Activity activity, File file) {
        try {
            Uri uri = FileProvider.getUriForFile(activity,
                    activity.getPackageName() + FILE_PROVIDER_SUFFIX, file);
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(uri, "application/zip");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            activity.startActivity(intent);
        } catch (Throwable t) {
            openAxManager(activity);
        }
    }

    private static void openAxManager(Context context) {
        try {
            Intent launch = context.getPackageManager().getLaunchIntentForPackage(PKG_AXMANAGER);
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(launch);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void openUrl(Context context, String url) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
        } catch (Throwable ignored) {
        }
    }

    private static void openAllFilesSettings(Context context) {
        if (Build.VERSION.SDK_INT < 30) return;
        try {
            Intent intent = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION);
            intent.setData(Uri.parse("package:" + context.getPackageName()));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(intent);
        } catch (Throwable t) {
            try {
                Intent intent = new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION);
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                context.startActivity(intent);
            } catch (Throwable ignored) {
            }
        }
    }
}
