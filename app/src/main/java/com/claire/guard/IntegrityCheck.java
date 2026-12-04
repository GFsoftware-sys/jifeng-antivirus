package com.claire.guard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;

/**
 * 首次引导完成后的安装包自校验：
 *  - 先查 APK 内置的历史版本清单；
 *  - 未命中时从官网拉取 versions.json（包含当前版本）；
 *  - SHA-256 在任一清单中 → 官方包，再判断是否最新；
 *  - 远程获取成功但 SHA 不在清单 → 提示可能被篡改/二次打包；
 *  - 离线且内置清单没有记录 → 不误报，交由用户手动核对官网。
 */
public final class IntegrityCheck {

    private static final String OFFICIAL_URL = "https://jifeng-av.cc.cd/";
    private static final String REMOTE_MANIFEST = OFFICIAL_URL + "versions.json";

    private IntegrityCheck() {
    }

    public static void checkAfterGuide(final Activity activity) {
        if (activity == null) return;
        if (!Prefs.isGuideShown(activity)) return;
        if (Prefs.isIntegrityChecked(activity)) return;
        Prefs.markIntegrityChecked(activity);

        new Thread(new Runnable() {
            @Override
            public void run() {
                final String sha = sha256(new File(activity.getApplicationInfo().sourceDir));
                final VersionManifest local = VersionManifest.load(activity);
                final VersionManifest remote = fetchRemote();
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        evaluate(activity, sha, local, remote);
                    }
                });
            }
        }, "jifeng-integrity").start();
    }

    private static void evaluate(Activity a, String sha, VersionManifest local,
                                 VersionManifest remote) {
        if (a.isFinishing() || sha == null || sha.isEmpty()) return;
        VersionManifest.Entry entry = local == null ? null : local.findBySha(sha);
        if (entry == null && remote != null) entry = remote.findBySha(sha);
        if (entry == null) {
            // 远程失败时无法确认，不弹篡改，避免离线误报。
            if (remote != null) showTampered(a);
            return;
        }
        String latest = latest(local, remote);
        if (!latest.isEmpty() && !entry.version.equals(latest)) {
            showUpdate(a, entry.version, latest);
        }
    }

    private static String latest(VersionManifest local, VersionManifest remote) {
        String a = local == null ? "" : local.latest;
        String b = remote == null ? "" : remote.latest;
        if (a.isEmpty()) return b;
        if (b.isEmpty()) return a;
        return compareVersion(a, b) >= 0 ? a : b;
    }

    private static int compareVersion(String a, String b) {
        String[] x = a.split("\\.");
        String[] y = b.split("\\.");
        int n = Math.max(x.length, y.length);
        for (int i = 0; i < n; i++) {
            int xi = i < x.length ? parseInt(x[i]) : 0;
            int yi = i < y.length ? parseInt(y[i]) : 0;
            if (xi != yi) return xi < yi ? -1 : 1;
        }
        return 0;
    }

    private static int parseInt(String s) {
        try {
            return Integer.parseInt(s.trim());
        } catch (Exception e) {
            return 0;
        }
    }

    private static VersionManifest fetchRemote() {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(REMOTE_MANIFEST).openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestProperty("User-Agent", "jifeng-integrity");
            if (conn.getResponseCode() != 200) return null;
            try (InputStream in = conn.getInputStream()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
                return VersionManifest.parse(new String(out.toByteArray(), "UTF-8"));
            }
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static void showTampered(Activity a) {
        new AlertDialog.Builder(a)
                .setTitle("安装包校验失败")
                .setMessage("当前安装包的 SHA-256 不在官方版本列表中，可能被篡改或二次打包。\n\n"
                        + "如果你是付费购买获得本软件，请立即联系商家退款，并向平台举报。\n\n"
                        + "疾风反病毒完全开源、永久免费，官方安装包与源码都可以在官网或 GitHub 免费获取。")
                .setPositiveButton("前往官网", (d, w) -> openOfficial(a))
                .setNegativeButton("稍后", null)
                .show();
    }

    private static void showUpdate(Activity a, String current, String latest) {
        new AlertDialog.Builder(a)
                .setTitle("发现新版本")
                .setMessage("当前版本 v" + current + "，最新版本 v" + latest + "。\n\n"
                        + "建议前往官网下载最新版，并在安装前核对页面上公布的 SHA-256。\n\n"
                        + "疾风反病毒完全开源、永久免费；若你是付费购买，请立即联系商家退款并举报。")
                .setPositiveButton("前往官网", (d, w) -> openOfficial(a))
                .setNegativeButton("稍后", null)
                .show();
    }

    private static void openOfficial(Activity a) {
        try {
            a.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(OFFICIAL_URL)));
        } catch (Exception ignored) {
        }
    }

    private static String sha256(File file) {
        if (file == null || !file.isFile()) return "";
        try (FileInputStream in = new FileInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) md.update(buf, 0, n);
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) sb.append(String.format("%02X", b));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
