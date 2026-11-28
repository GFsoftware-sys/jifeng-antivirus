package com.claire.guard;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.os.FileObserver;
import android.os.SystemClock;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * 文件反加密（防勒索）。
 *
 * 与旧版只在应用私有目录放诱饵相比，本版做了四点增强：
 *  1) 蜜罐放到勒索真正会遍历的共享目录（DCIM / Documents / Download / Pictures /
 *     Tencent 下载目录），需要「所有文件访问」；没有权限时自动退回应用私有目录；
 *  2) FileObserver 监听蜜罐目录与目标根目录，事件后 300ms 复核，15 秒轮询只作兜底；
 *  3) 勒索扩展名（.locked/.enc/.crypt…）直接命中；同一目录 5 秒内 ≥40 次写入事件
 *     记录为疑似批量写入（只告警，不自动冻结，避免误伤文件管理器/相机）；
 *  4) 溯源优先看前台存储应用，再用 Shizuku 读 /proc/&lt;pid&gt;/fd 找到真正打开目标目录
 *     的进程；先冻结再恢复蜜罐，并把勒索事件并入 BehaviorChain。
 */
public final class FileGuard {

    private static final long INTERVAL_MS = 15_000;
    private static final long EVENT_VERIFY_DELAY_MS = 300;
    private static final long DEBOUNCE_MS = 60_000;
    private static final long BURST_WINDOW_MS = 5_000;
    private static final int BURST_LIMIT = 40;
    private static final long BURST_LOG_THROTTLE_MS = 60_000;

    private static final String SIG_FILE = "honeypot.sig";
    private static final String BACKUP_DIR = "honeypot_backup";
    private static final String HP_DIR = ".jifeng_hp";
    private static final String FALLBACK_DIR = "疾风蜜罐";

    private static final String[] HONEY_NAMES = {
            "IMG_20260918_094512.jpg",
            "会议纪要_2026Q3.docx",
            "报价单_2026-08.pdf",
            "家庭照片_备份.png"
    };

    /** 常见勒索扩展名：出现即高置信，不必等蜜罐被改。 */
    private static final String[] RANSOM_EXTS = {
            ".locked", ".enc", ".encrypted", ".crypt", ".crypto", ".bit",
            ".zeppelin", ".lock", ".ryuk", ".conti", ".phobos", ".djvu",
            ".wannacry", ".wcry", ".maze", ".revil", ".sodinokibi", ".lockbit",
            ".blackcat", ".babuk", ".wncry", ".kraken", ".cerber"
    };

    private static volatile boolean running;
    private static Thread thread;
    private static long lastHitAt;
    private static String lastHitKey = "";
    private static volatile boolean verifying;
    private static volatile long lastBurstLogAt;

    private static final Object OBS_LOCK = new Object();
    private static final List<FileObserver> OBSERVERS = new ArrayList<>();
    private static final Map<String, long[]> BURST = new LinkedHashMap<>();

    private FileGuard() {
    }

    public static synchronized void start(Context c) {
        if (running) return;
        running = true;
        final Context app = c.getApplicationContext();
        thread = new Thread(new Runnable() {
            @Override
            public void run() {
                loop(app);
            }
        }, "guard-file");
        thread.setDaemon(true);
        thread.start();
        deployNow(app);
    }

    public static synchronized void stop() {
        running = false;
        thread = null;
        stopObservers();
    }

    /** 开关打开 / 获得所有文件访问权限后调用：补放蜜罐并重建监听。 */
    public static void deployNow(final Context c) {
        if (!Prefs.isFileGuard(c)) return;
        final Context app = c.getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                deploy(app);
            }
        }, "guard-file-deploy").start();
    }

    /** 关闭开关时清理所有蜜罐、备份、基线与监听。 */
    public static void removeHoneypots(Context c) {
        stopObservers();
        List<String> paths = new ArrayList<>(loadBaseline(c).keySet());
        for (String p : paths) {
            try {
                new File(p).delete();
            } catch (Exception ignored) {
            }
        }
        for (File dir : honeyDirs(c)) deleteDirContents(dir);
        deleteDirContents(backupDir(c));
        try {
            new File(c.getFilesDir(), SIG_FILE).delete();
        } catch (Exception ignored) {
        }
    }

    /** 是否已获得共享存储写权限（Android 11+ 为「所有文件访问」）。 */
    public static boolean hasSharedStorage(Context c) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                return Environment.isExternalStorageManager();
            }
            return c.checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable e) {
            return false;
        }
    }

    private static void loop(Context app) {
        while (running) {
            try {
                if (Prefs.isFileGuard(app)) {
                    tick(app);
                }
            } catch (Throwable ignored) {
            }
            try {
                Thread.sleep(INTERVAL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    /** 一轮兜底核对：基线缺失先放蜜罐；否则逐个比对。 */
    private static void tick(Context c) {
        Map<String, Long> baseline = loadBaseline(c);
        if (baseline.isEmpty()) {
            deploy(c);
            return;
        }
        for (Map.Entry<String, Long> en : baseline.entrySet()) {
            File f = new File(en.getKey());
            long now = f.exists() ? signature(f) : -1;
            if (now != en.getValue()) {
                // 权限被撤销后共享目录不可见，不能把“看不到”误判成勒索删除
                if (!f.exists() && en.getKey().contains("/" + HP_DIR + "/")
                        && !hasSharedStorage(c)) {
                    continue;
                }
                handleTamper(c, en.getKey(), f.getParentFile(), "蜜罐被改写/加密");
                return;
            }
        }
    }

    /** 放蜜罐：优先共享目录，没有权限退回应用外部目录。 */
    private static void deploy(Context c) {
        Map<String, Long> sigs = new LinkedHashMap<>(loadBaseline(c));
        File bdir = backupDir(c);
        if (!bdir.exists()) bdir.mkdirs();

        List<File> roots = targetRoots(c);
        if (roots.isEmpty()) {
            sigs.putAll(createHoneypots(fallbackDir(c), bdir, 0));
        } else {
            int i = 0;
            for (File root : roots) {
                File hp = new File(root, HP_DIR);
                sigs.putAll(createHoneypots(hp, bdir, i++));
            }
        }
        saveBaseline(c, sigs);
        startObservers(c);
        if (!sigs.isEmpty()) {
            Prefs.addLog(c, "文件反加密：已在 "
                    + (roots.isEmpty() ? "应用私有目录（未获所有文件访问）" : roots.size() + " 个共享目录")
                    + "释放 " + sigs.size() + " 个蜜罐并建立基线");
        }
    }

    private static Map<String, Long> createHoneypots(File dir, File bdir, int slot) {
        Map<String, Long> out = new LinkedHashMap<>();
        if (!dir.exists() && !dir.mkdirs()) return out;
        for (int k = 0; k < HONEY_NAMES.length; k++) {
            String raw = HONEY_NAMES[(slot + k) % HONEY_NAMES.length];
            File f = new File(dir, raw);
            try {
                if (!f.exists()) writeBait(f, raw);
                // 备份：用路径哈希命名，恢复时不需要再算文件名
                File bak = new File(bdir, backupName(f.getAbsolutePath()));
                if (!bak.exists()) copy(f, bak);
                out.put(f.getAbsolutePath(), signature(f));
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private static void writeBait(File f, String name) throws Exception {
        String content = "疾风反加密诱饵 · " + name + "\n"
                + "本文件为防护诱饵，请勿编辑。\n"
                + "编号：" + Integer.toHexString((f.getAbsolutePath() + System.currentTimeMillis()).hashCode());
        FileOutputStream out = new FileOutputStream(f);
        out.write(content.getBytes("UTF-8"));
        out.close();
    }

    // ---------- FileObserver ----------

    private static void startObservers(Context c) {
        stopObservers();
        List<File> dirs = new ArrayList<>();
        List<File> roots = targetRoots(c);
        if (roots.isEmpty()) {
            dirs.add(fallbackDir(c));
        } else {
            for (File root : roots) {
                dirs.add(root);
                dirs.add(new File(root, HP_DIR));
            }
        }
        synchronized (OBS_LOCK) {
            for (final File dir : dirs) {
                if (!dir.exists()) continue;
                try {
                    FileObserver o = new FileObserver(dir.getAbsolutePath(),
                            FileObserver.CREATE | FileObserver.MODIFY | FileObserver.MOVED_TO
                                    | FileObserver.DELETE | FileObserver.MOVED_FROM
                                    | FileObserver.ATTRIB | FileObserver.CLOSE_WRITE) {
                        @Override
                        public void onEvent(int event, String path) {
                            try {
                                onFsEvent(c, dir, event, path);
                            } catch (Throwable ignored) {
                            }
                        }
                    };
                    o.startWatching();
                    OBSERVERS.add(o);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void stopObservers() {
        synchronized (OBS_LOCK) {
            for (FileObserver o : OBSERVERS) {
                try {
                    o.stopWatching();
                } catch (Exception ignored) {
                }
            }
            OBSERVERS.clear();
        }
    }

    private static void onFsEvent(Context c, File dir, int event, String path) {
        if (path == null || path.isEmpty()) return;
        String name = path.toLowerCase();
        for (String ext : RANSOM_EXTS) {
            if (name.endsWith(ext)) {
                File f = new File(dir, path);
                handleTamper(c, f.getAbsolutePath(), dir, "勒索扩展名 " + ext);
                return;
            }
        }
        if ((event & (FileObserver.CREATE | FileObserver.MODIFY | FileObserver.MOVED_TO
                | FileObserver.CLOSE_WRITE)) != 0) {
            countBurst(c, dir);
        }
        // 蜜罐目录的写入/改名/删除：300ms 后复核内容
        if (dir.getName().equals(HP_DIR) || dir.getName().equals(FALLBACK_DIR)) {
            scheduleVerify(c);
        }
    }

    private static void countBurst(Context c, File dir) {
        long now = SystemClock.elapsedRealtime();
        long[] win;
        synchronized (BURST) {
            win = BURST.get(dir.getAbsolutePath());
            if (win == null || now - win[0] > BURST_WINDOW_MS) {
                win = new long[]{now, 0};
                BURST.put(dir.getAbsolutePath(), win);
            }
            win[1]++;
            if (win[1] < BURST_LIMIT) return;
            win[0] = now;
            win[1] = 0;
        }
        if (now - lastBurstLogAt < BURST_LOG_THROTTLE_MS) return;
        lastBurstLogAt = now;
        Prefs.addLog(c, "文件反加密：目录「" + dir.getName() + "」5 秒内出现 "
                + BURST_LIMIT + " 次以上写入事件，疑似批量改写（未自动冻结，避免误伤文件管理器/相机）");
    }

    private static void scheduleVerify(final Context c) {
        if (verifying) return;
        verifying = true;
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Thread.sleep(EVENT_VERIFY_DELAY_MS);
                    tick(c);
                } catch (Throwable ignored) {
                } finally {
                    verifying = false;
                }
            }
        }, "fileguard-verify").start();
    }

    // ---------- 命中处理 ----------

    private static void handleTamper(Context c, String path, File dir, String reason) {
        long now = SystemClock.elapsedRealtime();
        if (path.equals(lastHitKey) && now - lastHitAt < DEBOUNCE_MS) return;
        lastHitKey = path;
        lastHitAt = now;

        List<String> targets = attribute(c, dir);
        Prefs.addLog(c, "文件反加密：" + reason + "（" + path + "），溯源目标 "
                + (targets.isEmpty() ? "未知（仅告警）" : targets.toString()) + "，先冻结再恢复");

        if (!targets.isEmpty()) {
            int frozen = 0;
            for (String p : targets) {
                if (ShizukuShell.ready()) {
                    if (ShizukuShell.disableUser(c, p)) frozen++;
                    else MonitorEngine.killProcess(c, p);
                } else {
                    int hidden = DhizukuGuard.freezeSync(c, Collections.singletonList(p));
                    if (hidden > 0) frozen++;
                    else MonitorEngine.killProcess(c, p);
                }
                BehaviorChain.record(c, p, BehaviorChain.EVT_RANSOM);
            }
            if (frozen > 0) {
                Prefs.addFrozenApps(c, targets);
                Prefs.addLog(c, "文件反加密：已冻结 " + frozen + " 个勒索嫌疑应用");
            }
        }

        restoreHoneypots(c);

        AlertHelper.show(c, "疾风反病毒 · 文件反加密拦截",
                "检测到「" + path + "」被改写/加密（" + reason + "）——这是勒索病毒批量加密文件的特征。\n\n"
                        + "溯源目标：" + (targets.isEmpty() ? "未知应用" : targets.toString()) + "\n"
                        + "已优先冻结嫌疑应用并恢复蜜罐文件。\n\n"
                        + "真实文件若无密钥无法自动解密：请立即开飞行模式、卸载该应用；"
                        + "蜜罐已恢复，处置记录见防护日志。",
                targets.isEmpty() ? null : targets.get(0));
    }

    /**
     * 溯源：前台存储应用优先；再用 Shizuku 读 /proc/&lt;pid&gt;/fd，找真正打开
     * 目标目录的进程；只有 fd 证据的非前台应用才纳入，降低误伤。
     */
    private static List<String> attribute(Context c, File dir) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        String fg = AutoGrantService.currentFgPkg();
        if (fg == null || fg.isEmpty()) fg = DetectionProcess.foregroundPkg();
        if (fg != null && !fg.isEmpty() && MonitorEngine.isFreezeCandidate(c, fg)
                && isStorageCapable(c, fg)) {
            out.add(fg);
        }
        if (!ShizukuShell.ready()) return new ArrayList<>(out);

        try {
            PackageManager pm = c.getPackageManager();
            int checked = 0;
            for (PackageInfo pi : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
                if (checked >= 6 || out.size() >= 4) break;
                String pkg = pi.packageName;
                if (pkg == null || pkg.equals(fg) || out.contains(pkg)) continue;
                if (!MonitorEngine.isFreezeCandidate(c, pkg)) continue;
                if (!isStorageCapable(c, pkg)) continue;
                String pid = firstPid(c, pkg);
                if (pid == null) continue;
                checked++;
                String fds = ShizukuShell.exec(c, "ls -l /proc/" + pid + "/fd");
                if (fds == null) continue;
                String dirPath = dir != null ? dir.getAbsolutePath() : "";
                if ((!dirPath.isEmpty() && fds.contains(dirPath))
                        || fds.contains(HP_DIR)) {
                    out.add(pkg);
                }
            }
        } catch (Exception ignored) {
        }
        return new ArrayList<>(out);
    }

    private static String firstPid(Context c, String pkg) {
        String out = ShizukuShell.exec(c, "pidof " + pkg);
        if (out == null) return null;
        out = out.trim();
        if (out.isEmpty()) return null;
        int sp = out.indexOf(' ');
        return sp > 0 ? out.substring(0, sp) : out;
    }

    private static boolean isStorageCapable(Context c, String pkg) {
        try {
            PackageInfo pi = c.getPackageManager()
                    .getPackageInfo(pkg, PackageManager.GET_PERMISSIONS);
            if (pi.requestedPermissions == null) return false;
            for (String p : pi.requestedPermissions) {
                if ("android.permission.MANAGE_EXTERNAL_STORAGE".equals(p)
                        || "android.permission.WRITE_EXTERNAL_STORAGE".equals(p)
                        || "android.permission.WRITE_MEDIA_STORAGE".equals(p)) {
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /** 恢复所有蜜罐原文（真正的用户文件仍需备份/密钥）。 */
    private static void restoreHoneypots(Context c) {
        Map<String, Long> sigs = new LinkedHashMap<>();
        File bdir = backupDir(c);
        int restored = 0;
        for (Map.Entry<String, Long> en : loadBaseline(c).entrySet()) {
            File dst = new File(en.getKey());
            File bak = new File(bdir, backupName(en.getKey()));
            try {
                if (!bak.exists()) continue;
                copy(bak, dst);
                sigs.put(en.getKey(), signature(dst));
                restored++;
            } catch (Exception ignored) {
            }
        }
        saveBaseline(c, sigs);
        if (restored > 0) Prefs.addLog(c, "文件反加密：已从备份恢复 " + restored + " 个蜜罐（等效解密）");
    }

    // ---------- 目录/文件/基线 ----------

    private static List<File> targetRoots(Context c) {
        List<File> roots = new ArrayList<>();
        if (!hasSharedStorage(c)) return roots;
        try {
            File ext = Environment.getExternalStorageDirectory();
            addDir(roots, new File(ext, "DCIM"));
            addDir(roots, new File(ext, "Documents"));
            addDir(roots, new File(ext, "Download"));
            addDir(roots, new File(ext, "Pictures"));
            addDir(roots, new File(ext, "Tencent/MicroMsg/Download"));
            addDir(roots, new File(ext, "Tencent/QQfile_recv"));
        } catch (Exception ignored) {
        }
        return roots;
    }

    private static void addDir(List<File> list, File dir) {
        if (dir != null && dir.isDirectory() && dir.canWrite()) list.add(dir);
    }

    private static List<File> honeyDirs(Context c) {
        List<File> out = new ArrayList<>();
        List<File> roots = targetRoots(c);
        if (roots.isEmpty()) {
            out.add(fallbackDir(c));
        } else {
            for (File root : roots) out.add(new File(root, HP_DIR));
        }
        return out;
    }

    private static File fallbackDir(Context c) {
        File ext = c.getExternalFilesDir(null);
        File base = ext != null ? ext : c.getFilesDir();
        return new File(base, FALLBACK_DIR);
    }

    private static File backupDir(Context c) {
        return new File(c.getFilesDir(), BACKUP_DIR);
    }

    private static String backupName(String path) {
        return Integer.toHexString(path.hashCode()) + ".bak";
    }

    private static void copy(File src, File dst) throws Exception {
        FileInputStream in = new FileInputStream(src);
        FileOutputStream out = new FileOutputStream(dst);
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        in.close();
        out.close();
    }

    private static void deleteDirContents(File dir) {
        try {
            File[] fs = dir.listFiles();
            if (fs != null) for (File f : fs) {
                if (f.isDirectory()) deleteDirContents(f);
                f.delete();
            }
            // 只删我们自己创建的隐藏蜜罐目录，用户目录与备份目录保留
            if (dir.getName().equals(HP_DIR)) dir.delete();
        } catch (Exception ignored) {
        }
    }

    /** 指纹：长度 + FNV 内容哈希。 */
    private static long signature(File f) {
        long h = 1125899906842597L ^ f.length();
        try {
            FileInputStream in = new FileInputStream(f);
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                for (int i = 0; i < n; i++) h = 31 * h + buf[i];
            }
            in.close();
        } catch (Exception ignored) {
            return -2;
        }
        return h;
    }

    private static Map<String, Long> loadBaseline(Context c) {
        Map<String, Long> map = new LinkedHashMap<>();
        try {
            File f = new File(c.getFilesDir(), SIG_FILE);
            if (!f.exists()) return map;
            BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f)));
            String line;
            while ((line = br.readLine()) != null) {
                int i = line.lastIndexOf('=');
                if (i <= 0) continue;
                try {
                    map.put(line.substring(0, i), Long.parseLong(line.substring(i + 1)));
                } catch (Exception ignored) {
                }
            }
            br.close();
        } catch (Exception ignored) {
        }
        return map;
    }

    private static void saveBaseline(Context c, Map<String, Long> sigs) {
        try {
            File f = new File(c.getFilesDir(), SIG_FILE);
            FileOutputStream out = new FileOutputStream(f);
            StringBuilder sb = new StringBuilder();
            for (Map.Entry<String, Long> en : sigs.entrySet()) {
                sb.append(en.getKey()).append('=').append(en.getValue()).append('\n');
            }
            out.write(sb.toString().getBytes("UTF-8"));
            out.close();
        } catch (Exception ignored) {
        }
    }
}
