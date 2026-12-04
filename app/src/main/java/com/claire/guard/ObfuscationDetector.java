package com.claire.guard;

import android.content.pm.ActivityInfo;
import android.content.pm.PackageInfo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 独立的混淆韧性评估（Obfuscation Detector）。
 *
 * 只做静态启发式判断，输出 0~100 的独立维度分数与人类可读的 indicators，
 * 不参与 ApkAnalyzer 原有 Risk Score 的计算；是否加权由上层融合逻辑决定。
 *
 * 信号与权重：
 *  1. 类名/方法名字符熵系统性偏低           20
 *  2. DexClassLoader/PathClassLoader/loadDex  20
 *  3. Runtime.exec/ProcessBuilder + 反射组合  25
 *  4. 悬浮窗权限 + 设备管理员接收器            15
 *  5. 高熵资源但代码未引用                    20
 */
public final class ObfuscationDetector {

    private static final int W_ENTROPY = 20;
    private static final int W_LOADER = 20;
    private static final int W_EXEC_REFLECT = 25;
    private static final int W_MANIFEST = 15;
    private static final int W_RESOURCE = 20;

    private static final int MAX_DEX_BYTES = 32 * 1024 * 1024;
    private static final int MAX_STRING_COUNT = 300_000;
    private static final int MAX_METHOD_COUNT = 200_000;
    private static final int MAX_RESOURCE_BYTES = 8 * 1024 * 1024;

    private ObfuscationDetector() {
    }

    public static final class Indicator {
        public final String name;
        public final int weight;
        public final String evidence;

        Indicator(String name, int weight, String evidence) {
            this.name = name;
            this.weight = weight;
            this.evidence = evidence;
        }
    }

    public static final class Result {
        public int score;
        public String verdict = "未发现明显混淆特征";
        public final List<Indicator> indicators = new ArrayList<>();

        public String toText() {
            StringBuilder sb = new StringBuilder();
            sb.append("【混淆韧性评分】").append(score).append("/100 — ").append(verdict).append('\n');
            for (Indicator i : indicators) {
                sb.append("· [").append(i.name).append(" +").append(i.weight).append("] ")
                        .append(i.evidence).append('\n');
            }
            return sb.toString();
        }
    }

    /** 分析 APK；阻塞调用，调用方需放后台线程。 */
    public static Result analyze(File apk, PackageInfo pi) {
        Result r = new Result();
        DexInfo info = new DexInfo();
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String name = e.getName();
                if (!name.endsWith(".dex")) continue;
                long size = e.getSize();
                if (size > MAX_DEX_BYTES) continue;
                byte[] data;
                try (InputStream in = zip.getInputStream(e)) {
                    data = readAll(in, MAX_DEX_BYTES);
                }
                parseDex(data, info);
            }
        } catch (Exception ignored) {
        }

        checkEntropy(info, r);
        checkDynamicLoading(info, r);
        checkExecReflect(info, r);
        checkManifest(pi, r);
        checkResources(apk, info, r);

        int total = 0;
        for (Indicator i : r.indicators) total += i.weight;
        r.score = Math.max(0, Math.min(100, total));
        if (r.score >= 70) {
            r.verdict = "高混淆/高对抗：存在系统性混淆与动态加载、反射组合，建议人工复核";
        } else if (r.score >= 40) {
            r.verdict = "中等混淆：存在多项抗分析特征，需结合行为与来源判断";
        } else if (r.score > 0) {
            r.verdict = "低混淆：仅个别特征，可能来自正常加固或第三方 SDK";
        }
        return r;
    }

    // ---------------------------------------------------------------------
    // 信号 1：类名/方法名字符熵系统性偏低
    // ---------------------------------------------------------------------
    private static void checkEntropy(DexInfo info, Result r) {
        int total = info.classNames.size() + info.methodNames.size();
        if (total < 50) return;
        double entropySum = 0;
        int shortCount = 0;
        for (String n : info.classNames) {
            entropySum += entropy(n);
            if (n.length() <= 2) shortCount++;
        }
        for (String n : info.methodNames) {
            entropySum += entropy(n);
            if (n.length() <= 2) shortCount++;
        }
        double avg = entropySum / total;
        double shortRatio = (double) shortCount / total;
        if (avg >= 2.2 || shortRatio <= 0.45) return;
        int weight = (int) Math.min(W_ENTROPY,
                8 + (2.2 - avg) * 10 + shortRatio * 8);
        weight = Math.max(8, weight);
        String evidence = String.format(Locale.US,
                "类名/方法名平均字符熵 %.2f bit（阈值 <2.2），长度≤2 的短标识符占比 %.0f%%（共 %d 个标识符），疑似 a/b/c 程序化命名",
                avg, shortRatio * 100, total);
        r.indicators.add(new Indicator("标识符低熵", weight, evidence));
    }

    // ---------------------------------------------------------------------
    // 信号 2：DexClassLoader / PathClassLoader / loadDex
    // ---------------------------------------------------------------------
    private static void checkDynamicLoading(DexInfo info, Result r) {
        if (!info.dynamicLoader) return;
        r.indicators.add(new Indicator("动态加载 DEX", W_LOADER,
                info.loaderEvidence.isEmpty()
                        ? "DEX 方法引用中出现 DexClassLoader/PathClassLoader 构造或 loadDex 调用"
                        : "DEX 方法引用中出现 " + info.loaderEvidence));
    }

    // ---------------------------------------------------------------------
    // 信号 3：Runtime.exec/ProcessBuilder 与反射组合
    // ---------------------------------------------------------------------
    private static void checkExecReflect(DexInfo info, Result r) {
        if (!(info.exec || info.processBuilder) || !info.reflect) return;
        String left = info.exec && info.processBuilder ? "Runtime.exec 与 ProcessBuilder"
                : (info.exec ? "Runtime.exec" : "ProcessBuilder");
        r.indicators.add(new Indicator("命令执行 + 反射组合", W_EXEC_REFLECT,
                "同一 DEX 内同时出现 " + left + " 与 java.lang.reflect（Method.invoke/getDeclaredMethod），"
                        + "具备动态执行与隐藏 API 调用组合"));
    }

    // ---------------------------------------------------------------------
    // 信号 4：Manifest 同时声明悬浮窗与设备管理员接收器
    // ---------------------------------------------------------------------
    private static void checkManifest(PackageInfo pi, Result r) {
        if (pi == null) return;
        boolean overlay = false;
        if (pi.requestedPermissions != null) {
            for (String p : pi.requestedPermissions) {
                if ("android.permission.SYSTEM_ALERT_WINDOW".equals(p)) {
                    overlay = true;
                    break;
                }
            }
        }
        if (!overlay || pi.receivers == null) return;
        String adminReceiver = null;
        for (ActivityInfo ri : pi.receivers) {
            boolean admin = false;
            if (ri.permission != null && ri.permission.contains("BIND_DEVICE_ADMIN")) admin = true;
            if (ri.metaData != null && ri.metaData.containsKey("android.app.device_admin")) admin = true;
            if (ri.name != null && ri.name.contains("DeviceAdmin")) admin = true;
            if (admin) {
                adminReceiver = ri.name == null ? "DeviceAdminReceiver" : ri.name;
                break;
            }
        }
        if (adminReceiver == null) return;
        r.indicators.add(new Indicator("悬浮窗 + 设备管理员", W_MANIFEST,
                "Manifest 同时声明 SYSTEM_ALERT_WINDOW 与设备管理员接收器 " + adminReceiver
                        + "，具备覆盖界面并阻止卸载的组合能力"));
    }

    // ---------------------------------------------------------------------
    // 信号 5：高熵资源但代码未引用
    // ---------------------------------------------------------------------
    private static void checkResources(File apk, DexInfo info, Result r) {
        List<String> suspicious = new ArrayList<>();
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String name = e.getName();
                if (!(name.startsWith("res/") || name.startsWith("assets/"))) continue;
                if (name.endsWith("/")) continue;
                if (isIgnoredResource(name)) continue;
                long size = e.getSize();
                if (size < 4096 || size > MAX_RESOURCE_BYTES) continue;
                byte[] data;
                try (InputStream in = zip.getInputStream(e)) {
                    data = readAll(in, MAX_RESOURCE_BYTES);
                }
                if (entropy(data) < 7.2) continue;
                String base = baseName(name);
                if (info.stringSet.contains(base)) continue;
                suspicious.add(name + "（" + (size / 1024) + " KB）");
                if (suspicious.size() >= 3) break;
            }
        } catch (Exception ignored) {
        }
        if (suspicious.isEmpty()) return;
        int weight = Math.min(W_RESOURCE, Math.max(8, suspicious.size() * 7));
        r.indicators.add(new Indicator("高熵未引用资源", weight,
                "发现高熵且 DEX 字符串池未引用的资源：" + String.join("、", suspicious)
                        + "，可能为加密载荷或隐藏数据"));
    }

    private static boolean isIgnoredResource(String name) {
        String lower = name.toLowerCase(Locale.US);
        return lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg")
                || lower.endsWith(".webp") || lower.endsWith(".gif") || lower.endsWith(".bmp")
                || lower.endsWith(".ico") || lower.endsWith(".svg") || lower.endsWith(".xml")
                || lower.endsWith(".so") || lower.endsWith(".ttf") || lower.endsWith(".otf")
                || lower.endsWith(".woff") || lower.endsWith(".woff2") || lower.endsWith(".mp3")
                || lower.endsWith(".ogg") || lower.endsWith(".wav") || lower.endsWith(".m4a")
                || lower.endsWith(".aac") || lower.endsWith(".mp4") || lower.endsWith(".webm")
                || lower.endsWith(".mkv") || lower.endsWith(".zip") || lower.endsWith(".jar")
                || lower.endsWith(".apk") || lower.endsWith(".dex") || lower.endsWith(".arsc");
    }

    // ---------------------------------------------------------------------
    // DEX 轻量解析（只读 header / string_ids / type_ids / method_ids / class_defs）
    // ---------------------------------------------------------------------
    private static final class DexInfo {
        final List<String> methodNames = new ArrayList<>();
        final Set<String> classNames = new HashSet<>();
        final Set<String> stringSet = new HashSet<>();
        boolean dynamicLoader;
        boolean exec;
        boolean processBuilder;
        boolean reflect;
        String loaderEvidence = "";
    }

    private static void parseDex(byte[] d, DexInfo info) {
        if (d == null || d.length < 112) return;
        if (!(d[0] == 'd' && d[1] == 'e' && d[2] == 'x' && d[3] == '\n')) return;
        int stringIdsSize = u4(d, 56);
        int stringIdsOff = u4(d, 60);
        int typeIdsSize = u4(d, 64);
        int typeIdsOff = u4(d, 68);
        int methodIdsSize = u4(d, 88);
        int methodIdsOff = u4(d, 92);
        int classDefsSize = u4(d, 96);
        int classDefsOff = u4(d, 100);
        if (stringIdsSize < 0 || stringIdsOff < 0 || stringIdsSize > MAX_STRING_COUNT) return;

        int strLimit = Math.min(stringIdsSize, MAX_STRING_COUNT);
        for (int i = 0; i < strLimit; i++) {
            int off = stringIdsOff + i * 4;
            if (off + 4 > d.length) break;
            int dataOff = u4(d, off);
            String s = stringAt(d, dataOff);
            if (!s.isEmpty()) info.stringSet.add(s);
            if ("loadDex".equals(s)) {
                info.dynamicLoader = true;
                info.loaderEvidence = "loadDex";
            }
        }

        int typeLimit = Math.min(Math.max(typeIdsSize, 0), MAX_STRING_COUNT);
        int methodLimit = Math.min(Math.max(methodIdsSize, 0), MAX_METHOD_COUNT);
        for (int i = 0; i < typeLimit; i++) {
            int off = typeIdsOff + i * 4;
            if (off + 4 > d.length) break;
            int strIdx = u4(d, off);
            String desc = stringById(d, stringIdsOff, strIdx);
            if (desc.contains("DexClassLoader") || desc.contains("PathClassLoader")
                    || desc.contains("InMemoryDexClassLoader")) {
                info.dynamicLoader = true;
                if (info.loaderEvidence.isEmpty()) info.loaderEvidence = desc;
            }
        }

        for (int i = 0; i < methodLimit; i++) {
            int base = methodIdsOff + i * 8;
            if (base + 8 > d.length) break;
            int classIdx = u2(d, base);
            int nameIdx = u4(d, base + 4);
            String desc = "";
            if (classIdx >= 0 && classIdx < typeIdsSize) {
                int typeOff = typeIdsOff + classIdx * 4;
                if (typeOff + 4 <= d.length) {
                    desc = stringById(d, stringIdsOff, u4(d, typeOff));
                }
            }
            String name = stringById(d, stringIdsOff, nameIdx);
            if (name.isEmpty() || "<init>".equals(name) || "<clinit>".equals(name)) {
                if (name.isEmpty()) continue;
            }
            info.methodNames.add(name);
            if (("<init>".equals(name) || "loadDex".equals(name) || "loadClass".equals(name))
                    && (desc.equals("Ldalvik/system/DexClassLoader;")
                    || desc.equals("Ldalvik/system/PathClassLoader;")
                    || desc.equals("Ldalvik/system/InMemoryDexClassLoader;"))) {
                info.dynamicLoader = true;
                if (info.loaderEvidence.isEmpty()) info.loaderEvidence = desc + "->" + name;
            }
            if ("Ljava/lang/Runtime;".equals(desc) && "exec".equals(name)) info.exec = true;
            if ("Ljava/lang/ProcessBuilder;".equals(desc)
                    && ("<init>".equals(name) || "start".equals(name))) info.processBuilder = true;
            if (("Ljava/lang/reflect/Method;".equals(desc) && "invoke".equals(name))
                    || ("Ljava/lang/Class;".equals(desc)
                    && ("getMethod".equals(name) || "getDeclaredMethod".equals(name)))) {
                info.reflect = true;
            }
        }

        int classLimit = Math.min(Math.max(classDefsSize, 0), MAX_STRING_COUNT);
        for (int i = 0; i < classLimit; i++) {
            int off = classDefsOff + i * 32;
            if (off + 4 > d.length) break;
            int classIdx = u4(d, off);
            if (classIdx < 0 || classIdx >= typeIdsSize) continue;
            int typeOff = typeIdsOff + classIdx * 4;
            if (typeOff + 4 > d.length) continue;
            String desc = stringById(d, stringIdsOff, u4(d, typeOff));
            String simple = simpleName(desc);
            if (!simple.isEmpty()) info.classNames.add(simple);
        }
    }

    private static String simpleName(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) return "";
        String s = descriptor;
        if (s.charAt(0) == 'L' && s.endsWith(";")) s = s.substring(1, s.length() - 1);
        int slash = s.lastIndexOf('/');
        if (slash >= 0 && slash + 1 < s.length()) s = s.substring(slash + 1);
        int dollar = s.indexOf('$');
        if (dollar > 0) s = s.substring(0, dollar);
        return s;
    }

    private static String baseName(String path) {
        int slash = path.lastIndexOf('/');
        String name = slash >= 0 ? path.substring(slash + 1) : path;
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) : name;
    }

    private static double entropy(String s) {
        if (s == null || s.isEmpty()) return 0;
        int[] freq = new int[256];
        for (int i = 0; i < s.length(); i++) freq[s.charAt(i) & 0xff]++;
        double e = 0;
        for (int f : freq) {
            if (f == 0) continue;
            double p = (double) f / s.length();
            e -= p * (Math.log(p) / Math.log(2));
        }
        return e;
    }

    private static double entropy(byte[] data) {
        if (data == null || data.length == 0) return 0;
        int[] freq = new int[256];
        for (byte b : data) freq[b & 0xff]++;
        double e = 0;
        for (int f : freq) {
            if (f == 0) continue;
            double p = (double) f / data.length;
            e -= p * (Math.log(p) / Math.log(2));
        }
        return e;
    }

    private static String stringById(byte[] d, int stringIdsOff, int idx) {
        if (idx < 0) return "";
        int off = stringIdsOff + idx * 4;
        if (off < 0 || off + 4 > d.length) return "";
        return stringAt(d, u4(d, off));
    }

    private static String stringAt(byte[] d, int dataOff) {
        if (dataOff <= 0 || dataOff >= d.length) return "";
        int[] p = new int[]{dataOff};
        int len = uleb128(d, p);
        if (len < 0) return "";
        int start = p[0];
        int end = start;
        while (end < d.length && d[end] != 0) end++;
        if (end <= start) return "";
        int n = Math.min(len, end - start);
        try {
            return new String(d, start, n, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    private static int uleb128(byte[] d, int[] pos) {
        int result = 0;
        int shift = 0;
        int p = pos[0];
        while (p < d.length && shift < 32) {
            int b = d[p++] & 0xff;
            result |= (b & 0x7f) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
        }
        pos[0] = p;
        return result;
    }

    private static int u2(byte[] d, int off) {
        if (off < 0 || off + 2 > d.length) return 0;
        return (d[off] & 0xff) | ((d[off + 1] & 0xff) << 8);
    }

    private static int u4(byte[] d, int off) {
        if (off < 0 || off + 4 > d.length) return 0;
        return (d[off] & 0xff)
                | ((d[off + 1] & 0xff) << 8)
                | ((d[off + 2] & 0xff) << 16)
                | ((d[off + 3] & 0xff) << 24);
    }

    private static byte[] readAll(InputStream in, int max) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        int total = 0;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > max) break;
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }
}
