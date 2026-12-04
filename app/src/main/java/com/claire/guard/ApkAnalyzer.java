package com.claire.guard;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.ActivityInfo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * APK 本地拆包分析（完全离线、不需要上传、不消耗流量）：
 *  - 清单信息：包名、版本、targetSdk、签名证书指纹；
 *  - 权限：危险权限 + 无障碍/设备管理员/悬浮窗/静默安装/全盘存储等敏感权限；
 *  - 组件：无障碍服务、设备管理员接收器、是否有桌面入口；
 *  - DEX 特征字符串：shell 执行、Shizuku、动态加载、加密/勒索、悬浮窗、间谍能力；
 *  - 资产：Lua 生成器载荷、原生库数量；
 *  - 汇总评分与结论。
 *
 * 结论只是静态特征判断，不代表绝对安全；可再配合"在线沙箱/分析平台"或可选 AI 复核。
 */
public final class ApkAnalyzer {

    private ApkAnalyzer() {
    }

    /** 分析报告。 */
    public static class Report {
        public String fileName = "";
        public long size;
        public String sha256 = "";
        public String pkg = "";
        public String label = "";
        public String versionName = "";
        public int versionCode;
        public int targetSdk;
        public String signer = "";
        public boolean hasLauncher;
        public int dexCount;
        public int nativeLibCount;
        public int luaAssets;
        public int score;
        public String verdict = "";
        /** 独立混淆韧性评分：不参与上面的 score 计算，由上层融合逻辑决定是否加权。 */
        public int obfuscationScore;
        public String obfuscationVerdict = "";
        public final List<ObfuscationDetector.Indicator> obfuscationIndicators = new ArrayList<>();
        public final List<String> permissions = new ArrayList<>();
        public final List<String> components = new ArrayList<>();
        public final List<String> hits = new ArrayList<>();

        /** 完整报告文本（展示/送 AI 共用）。 */
        public String toText() {
            StringBuilder sb = new StringBuilder();
            sb.append("文件：").append(fileName).append('\n');
            sb.append("大小：").append(size / 1024).append(" KB\n");
            sb.append("SHA-256：").append(sha256).append('\n');
            if (pkg.isEmpty()) {
                sb.append("\n不是有效 APK：无法解析清单\n");
                return sb.toString();
            }
            sb.append("包名：").append(pkg).append('\n');
            sb.append("应用名：").append(label).append('\n');
            sb.append("版本：").append(versionName).append(" (").append(versionCode).append(")\n");
            sb.append("targetSdk：").append(targetSdk).append('\n');
            sb.append("桌面入口：").append(hasLauncher ? "有" : "无（隐藏形态）").append('\n');
            sb.append("签名证书：").append(signer).append('\n');
            sb.append("DEX 数量：").append(dexCount)
                    .append("  ·  原生库：").append(nativeLibCount)
                    .append("  ·  Lua 资产：").append(luaAssets).append('\n');

            sb.append("\n【风险评分】").append(score).append(" — ").append(verdict).append('\n');
            sb.append("\n【混淆韧性评分】").append(obfuscationScore).append("/100 — ")
                    .append(obfuscationVerdict).append('\n');
            for (ObfuscationDetector.Indicator i : obfuscationIndicators) {
                sb.append("· [").append(i.name).append(" +").append(i.weight).append("] ")
                        .append(i.evidence).append('\n');
            }
            if (!components.isEmpty()) {
                sb.append("\n【敏感组件】\n");
                for (String s : components) sb.append("· ").append(s).append('\n');
            }
            if (!hits.isEmpty()) {
                sb.append("\n【DEX 特征命中】\n");
                for (String s : hits) sb.append("· ").append(s).append('\n');
            }
            if (!permissions.isEmpty()) {
                sb.append("\n【敏感权限】\n");
                for (String s : permissions) sb.append("· ").append(s).append('\n');
            }
            return sb.toString();
        }
    }

    /** 分析一个 APK 文件（阻塞，调用方需放后台线程）。 */
    public static Report analyze(Context c, File apk) {
        Report r = new Report();
        r.fileName = apk.getName();
        r.size = apk.length();
        r.sha256 = sha256(apk);
        try {
            PackageManager pm = c.getPackageManager();
            int flags = PackageManager.GET_ACTIVITIES
                    | PackageManager.GET_SERVICES
                    | PackageManager.GET_RECEIVERS
                    | PackageManager.GET_PROVIDERS
                    | PackageManager.GET_PERMISSIONS
                    | PackageManager.GET_SIGNATURES
                    | PackageManager.GET_META_DATA;
            PackageInfo pi = pm.getPackageArchiveInfo(apk.getAbsolutePath(), flags);
            if (pi == null) {
                r.verdict = "无法解析：不是有效 APK";
                return r;
            }
            ApplicationInfo ai = pi.applicationInfo;
            if (ai != null) {
                ai.sourceDir = apk.getAbsolutePath();
                ai.publicSourceDir = apk.getAbsolutePath();
                try {
                    r.label = pm.getApplicationLabel(ai).toString();
                } catch (Exception ignored) {
                }
            }
            r.pkg = pi.packageName == null ? "" : pi.packageName;
            r.versionName = pi.versionName == null ? "" : pi.versionName;
            r.versionCode = pi.versionCode;
            r.targetSdk = ai == null ? 0 : ai.targetSdkVersion;
            if (pi.signatures != null && pi.signatures.length > 0) {
                r.signer = sha256(pi.signatures[0].toByteArray());
            }

            scanManifest(c, pi, apk, r);
            scanDex(apk, r);
            scanZipEntries(apk, r);
            // 独立维度：混淆韧性。只填充独立字段，不修改 score / verdict。
            ObfuscationDetector.Result ob = ObfuscationDetector.analyze(apk, pi);
            r.obfuscationScore = ob.score;
            r.obfuscationVerdict = ob.verdict;
            r.obfuscationIndicators.addAll(ob.indicators);
            score(r);
        } catch (Exception e) {
            r.verdict = "解析失败：" + e.getMessage();
        }
        return r;
    }

    /** 清单层：权限、组件、桌面入口、Shizuku。 */
    private static void scanManifest(Context c, PackageInfo pi, File apk, Report r) {
        boolean accessibility = false;
        boolean admin = false;
        boolean overlay = false;
        boolean boot = false;
        boolean installPkgs = false;
        boolean externalStorage = false;
        boolean shizuku = false;
        boolean camera = false;
        boolean mic = false;

        if (pi.requestedPermissions != null) {
            for (String p : pi.requestedPermissions) {
                switch (p) {
                    case "android.permission.BIND_ACCESSIBILITY_SERVICE":
                        accessibility = true;
                        break;
                    case "android.permission.BIND_DEVICE_ADMIN":
                        admin = true;
                        break;
                    case "android.permission.SYSTEM_ALERT_WINDOW":
                        overlay = true;
                        break;
                    case "android.permission.RECEIVE_BOOT_COMPLETED":
                        boot = true;
                        break;
                    case "android.permission.REQUEST_INSTALL_PACKAGES":
                        installPkgs = true;
                        break;
                    case "android.permission.MANAGE_EXTERNAL_STORAGE":
                        externalStorage = true;
                        break;
                    case "moe.shizuku.manager.permission.API_V23":
                    case "moe.shizuku.manager.permission.API":
                        shizuku = true;
                        break;
                    case "android.permission.CAMERA":
                        camera = true;
                        break;
                    case "android.permission.RECORD_AUDIO":
                        mic = true;
                        break;
                    default:
                        break;
                }
                if (isDangerous(p) && !r.permissions.contains(p)) r.permissions.add(p);
            }
        }

        // 无障碍服务常只把权限写在 <service android:permission> 上
        if (pi.services != null) {
            for (ServiceInfo si : pi.services) {
                if ("android.permission.BIND_ACCESSIBILITY_SERVICE".equals(si.permission)) {
                    accessibility = true;
                    r.components.add("无障碍服务：" + si.name);
                }
            }
        }
        if (pi.receivers != null) {
            for (ActivityInfo ri : pi.receivers) {
                if (ri.permission != null && ri.permission.contains("BIND_DEVICE_ADMIN")) {
                    admin = true;
                    r.components.add("设备管理员：" + ri.name);
                }
            }
        }
        if (pi.providers != null) {
            for (android.content.pm.ProviderInfo p : pi.providers) {
                if (p.authority != null && p.authority.endsWith(".shizuku")) shizuku = true;
            }
        }

        // 桌面入口：公开 API 读不到归档包的 intent-filter，改为直接扫清单二进制里的
        // CATEGORY_LAUNCHER 字符串（AXML 字符串池，UTF-8 / UTF-16LE 两种编码都试）
        r.hasLauncher = manifestHasLauncher(apk);

        if (!r.hasLauncher) r.components.add("无桌面图标（隐藏应用形态）");
        if (shizuku) r.components.add("声明 Shizuku 权限 / Provider（可用 shell 执行命令）");
        if (externalStorage) r.components.add("全盘存储访问（MANAGE_EXTERNAL_STORAGE）");
        if (overlay) r.components.add("悬浮窗覆盖（SYSTEM_ALERT_WINDOW）");
        if (installPkgs) r.components.add("静默安装（REQUEST_INSTALL_PACKAGES）");
        if (boot) r.components.add("开机自启");

        // 评分（与 MonitorEngine 的静态模型同源）
        if (accessibility) { r.score += 3; r.components.add("无障碍滥用前提"); }
        if (admin) r.score += 2;
        if (overlay) r.score += 1;
        if (!r.hasLauncher) r.score += 2;
        if (shizuku) r.score += 4;
        if (externalStorage) r.score += 2;
        if (installPkgs && !r.hasLauncher) r.score += 2;
        if (boot && !r.hasLauncher) r.score += 1;
        if (r.permissions.size() >= 10) r.score += 1;
        if (camera && mic && externalStorage) {
            r.score += 2;
            r.components.add("摄像头+麦克风+全盘存储（窃密组合）");
        }
    }

    /** DEX 字符串特征扫描：只做关键词命中，不做反编译。 */
    private static void scanDex(File apk, Report r) {
        List<String> hits = new ArrayList<>();
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String name = e.getName();
                if (!name.endsWith(".dex")) continue;
                r.dexCount++;
                byte[] data = readAll(zip.getInputStream(e));
                String s = printableStrings(data);
                check(s, hits, "shell 命令执行（Runtime.exec / ProcessBuilder / su）",
                        "Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;", "\"su\"", "\"sh\"");
                check(s, hits, "Shizuku shell 通道调用",
                        "moe/shizuku", "rikka/shizuku", "Shizuku");
                check(s, hits, "动态加载 DEX（DexClassLoader / loadDex）",
                        "Ldalvik/system/DexClassLoader;", "loadDex", "InMemoryDexClassLoader");
                check(s, hits, "加密/勒索行为特征（Cipher / 批量加密 / 后缀改名）",
                        "Ljavax/crypto/Cipher;", "encryptFile", "\".locked\"", "\".encrypt", "AES/GCM");
                check(s, hits, "无障碍服务（可读屏/模拟点击）",
                        "Landroid/accessibilityservice/AccessibilityService;");
                check(s, hits, "悬浮窗覆盖（WindowManager.addView）",
                        "Landroid/view/WindowManager;->addView");
                check(s, hits, "设备管理员（防卸载/锁屏）",
                        "Landroid/app/admin/DevicePolicyManager;->");
                check(s, hits, "静默安装调用（pm install / PackageInstaller）",
                        "Landroid/content/pm/PackageInstaller;", "\"pm\", \"install\"");
                check(s, hits, "录音/摄像头采集",
                        "Landroid/media/MediaRecorder;", "Landroid/media/AudioRecord;", "Landroid/hardware/Camera;");
                check(s, hits, "壁纸改写（恐吓壁纸）",
                        "Landroid/app/WallpaperManager;->setBitmap", "setStream");
                check(s, hits, "反射调用隐藏 API",
                        "Ljava/lang/reflect/Method;->invoke");
            }
        } catch (Exception ignored) {
        }
        r.hits.addAll(hits);
        // 特征命中的加权（同一类只计一次）
        for (String h : hits) {
            if (h.startsWith("shell")) r.score += 4;
            else if (h.startsWith("Shizuku")) r.score += 4;
            else if (h.startsWith("动态加载")) r.score += 3;
            else if (h.startsWith("加密/勒索")) r.score += 3;
            else if (h.startsWith("静默安装")) r.score += 2;
            else if (h.startsWith("录音/摄像头")) r.score += 1;
        }
    }

    /** 压缩包层：Lua 生成器载荷、原生库数量。 */
    private static void scanZipEntries(File apk, Report r) {
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (n.startsWith("lib/") && n.endsWith(".so")) r.nativeLibCount++;
                if (n.startsWith("assets/") && n.endsWith(".lua")) r.luaAssets++;
            }
        } catch (Exception ignored) {
        }
        if (r.luaAssets > 0) {
            r.hits.add("assets 含 " + r.luaAssets + " 个 Lua 脚本（AndroLua 锁机生成器常用形态，脚本常加密）");
            r.score += 4;
        }
    }

    private static void score(Report r) {
        if (r.score >= 8) {
            r.verdict = "高度可疑：多项恶意组合特征，建议不要安装";
        } else if (r.score >= 4) {
            r.verdict = "可疑：存在风险特征，安装前请谨慎核实来源";
        } else if (r.score > 0) {
            r.verdict = "低风险：仅有个别敏感能力，仍需确认来源可信";
        } else {
            r.verdict = "未发现明显恶意特征（不代表绝对安全）";
        }
    }

    /** 扫清单 AXML 字符串池，判断是否存在桌面入口（CATEGORY_LAUNCHER）。 */
    private static boolean manifestHasLauncher(File apk) {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry e = zip.getEntry("AndroidManifest.xml");
            if (e == null) return false;
            byte[] data = readAll(zip.getInputStream(e));
            String ascii = printableStrings(data);
            String utf16 = new String(data, "UTF-16LE");
            return ascii.contains("android.intent.category.LAUNCHER")
                    || utf16.contains("android.intent.category.LAUNCHER");
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isDangerous(String p) {
        for (String d : MonitorEngine.DANGEROUS) if (d.equals(p)) return true;
        return "android.permission.BIND_ACCESSIBILITY_SERVICE".equals(p)
                || "android.permission.BIND_DEVICE_ADMIN".equals(p)
                || "android.permission.SYSTEM_ALERT_WINDOW".equals(p)
                || "android.permission.REQUEST_INSTALL_PACKAGES".equals(p)
                || "android.permission.MANAGE_EXTERNAL_STORAGE".equals(p)
                || "moe.shizuku.manager.permission.API_V23".equals(p);
    }

    /** 命中判定：任一关键词出现即记一条（同类去重）。 */
    private static void check(String dex, List<String> hits, String label, String... keys) {
        if (dex == null || dex.isEmpty()) return;
        for (String k : keys) {
            if (dex.contains(k)) {
                if (!hits.contains(label)) hits.add(label);
                return;
            }
        }
    }

    /** 提取可打印字符串（>=5 字符），供关键词匹配。 */
    private static String printableStrings(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length / 3);
        StringBuilder cur = new StringBuilder();
        for (byte b : data) {
            if (b >= 32 && b < 127) {
                cur.append((char) b);
            } else {
                if (cur.length() >= 5) sb.append(cur).append('\n');
                cur.setLength(0);
            }
        }
        if (cur.length() >= 5) sb.append(cur);
        return sb.toString();
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        in.close();
        return bos.toByteArray();
    }

    private static String sha256(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(data);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private static String sha256(File f) {
        try (FileInputStream in = new FileInputStream(f)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            byte[] d = md.digest();
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }
}
