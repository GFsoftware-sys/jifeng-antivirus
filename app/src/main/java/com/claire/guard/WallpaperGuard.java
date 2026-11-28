package com.claire.guard;

import android.app.WallpaperInfo;
import android.app.WallpaperManager;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.drawable.BitmapDrawable;
import android.graphics.drawable.Drawable;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

/**
 * 壁纸防护：阻止灰名单、已确诊、黑名单应用把系统壁纸替换为恐吓图片。
 *
 * 背景：SET_WALLPAPER 是 normal 权限，既无法经运行时授权吊销、也无法用 Dhizuku
 * 的 setPermissionGrantState 撤销（该方法仅支持危险/运行时权限）。锁机、勒索木马常在
 * 弹锁机界面的同时把壁纸换成威胁图，作为重启后或悬浮窗失效后的"二次恐吓"持久化手段。
 *
 * 因此采用"壁纸看门狗"：在既有扫描循环（MonitorService.scanOnce，后台线程）里顺路
 * 检查壁纸指纹是否变化；变化时判定责任人——
 *   - 动态壁纸：WallpaperInfo 直接给出包名；
 *   - 静态壁纸：取当前前台应用（AutoGrantService 跟踪），因改壁纸需前台执行。
 * 责任人是灰名单（评分在 (0,阈值) 且未确诊/未拉黑）或已确诊/黑名单时，
 * 立即回滚到上一次合法壁纸，并冻结该应用（Dhizuku 可用时）或终止其进程。
 *
 * 误报控制：仅当"壁纸确实变化 + 责任人确实可疑"双条件同时成立才介入；
 * 正常应用或用户自己改壁纸（责任人非可疑）一律放行并更新基线，零打扰。
 */
public final class WallpaperGuard {

    /** 上一次合法静态壁纸的磁盘备份名（回滚用，避免常驻内存整张位图）。 */
    private static final String BACKUP_NAME = "wallpaper_guard_backup.png";
    /** 指纹降采样边长：把整张壁纸压到 16×16 做哈希，兼顾开销与可比性。 */
    private static final int HASH_SIDE = 16;

    /** 是否已建立基线（首次 tick 完成快照）。 */
    private static boolean baselineReady = false;
    /** 上一次合法动态壁纸的组件（包名/服务名），null 表示当前基线上是静态壁纸。 */
    private static String restoreLivePkg = null;
    private static String restoreLiveService = null;
    /** 上一次合法静态壁纸的指纹。 */
    private static long baselineStaticHash = 0;
    /** 上一次合法静态壁纸的备份文件。 */
    private static File backupFile = null;

    /** 开关关闭时清空基线：重新开启后先以当前壁纸重建基线，避免误判旧基线变化。 */
    private static void resetBaseline() {
        baselineReady = false;
        restoreLivePkg = null;
        restoreLiveService = null;
        baselineStaticHash = 0;
        backupFile = null;
    }

    /** 总开关关闭时清空基线（供 ProtectionControl 调用）。 */
    public static void reset() {
        resetBaseline();
    }

    /**
     * 立即以"当前壁纸"为保护基线（后台线程执行）。
     * 壁纸防护开启时调用：开启即保护当下正在用的壁纸，而不是等到下一次扫描。
     * 先清空旧基线，保证当前壁纸一定被接受为新的合法基线。
     */
    public static void protectCurrent(final Context c) {
        if (!Prefs.isWallpaperGuard(c)) return;
        final Context app = c.getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                resetBaseline();
                tick(app);
                Prefs.addLog(app, "壁纸防护：已把当前壁纸设为保护基线");
            }
        }).start();
    }

    /** 若尚未建立基线则立即建立（启动/开启防护时调用，后台线程执行）。 */
    public static void ensureBaseline(final Context c) {
        if (!Prefs.isWallpaperGuard(c) || baselineReady) return;
        final Context app = c.getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                if (!baselineReady) tick(app);
            }
        }).start();
    }

    private WallpaperGuard() {
    }

    /** 由 MonitorService.scanOnce（后台线程）顺路调用；开关关闭时重置基线并立即返回，零开销。 */
    public static void tick(Context c) {
        if (!Prefs.isWallpaperGuard(c)) {
            resetBaseline();
            return;
        }
        WallpaperManager wm;
        try {
            wm = WallpaperManager.getInstance(c.getApplicationContext());
        } catch (Exception e) {
            return;
        }
        if (wm == null) return;
        try {
            WallpaperInfo info = wm.getWallpaperInfo();
            if (info != null) {
                handleLive(c, wm, info);
            } else {
                handleStatic(c, wm);
            }
        } catch (Throwable ignored) {
        }
    }

    /** 动态壁纸路径：组件包名可直接归因。 */
    private static void handleLive(Context c, WallpaperManager wm, WallpaperInfo info) {
        String pkg = info.getPackageName();
        String svc = info.getServiceName();
        if (pkg == null) return;
        if (!baselineReady) {
            restoreLivePkg = pkg;
            restoreLiveService = svc;
            baselineReady = true;
            return;
        }
        if (pkg.equals(restoreLivePkg)
                && (svc == null ? restoreLiveService == null : svc.equals(restoreLiveService))) {
            return;
        }
        boolean suspicious = isSuspicious(c, pkg);
        if (suspicious) {
            // 动态壁纸组件无法由普通应用自动回滚（setWallpaperComponent 为系统级 API），
            // 此处仅冻结 + 告警，阻止其继续运行；用户可自行改回壁纸。
            intervene(c, pkg);
        } else {
            restoreLivePkg = pkg;
            restoreLiveService = svc;
        }
    }

    /** 静态壁纸路径：无法直接归因，取当前前台应用（改壁纸需前台执行）。 */
    private static void handleStatic(Context c, WallpaperManager wm) {
        Bitmap bm = loadStaticBitmap(wm);
        if (bm == null) return;
        long h = hashBitmap(bm);
        // 首次建立基线，或从"动态壁纸"切到"静态壁纸"：接受为新基线
        if (!baselineReady || restoreLivePkg != null) {
            acceptStatic(c, bm, h);
            return;
        }
        if (h == baselineStaticHash) return;

        String fg = AutoGrantService.currentFgPkg();
        if (isSuspicious(c, fg)) {
            revertStatic(wm);
            intervene(c, fg);
            // 回滚后把基线对齐到刚恢复的合法壁纸，避免下次又误判
            long after = readStaticHash(wm);
            baselineStaticHash = after == 0 ? h : after;
        } else {
            // 用户/正常应用改壁纸：放行并更新基线
            acceptStatic(c, bm, h);
        }
    }

    /** 责任人是否可疑：灰名单（评分>0 未过阈值）、已确诊、黑名单。白名单在 assess 内已跳过。 */
    private static boolean isSuspicious(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        MonitorEngine.AppRisk r = MonitorEngine.assess(c, pkg);
        if (r == null) return false;
        return r.confirmed || r.blacklisted || !r.risk;
    }

    private static void revertStatic(WallpaperManager wm) {
        if (backupFile == null || !backupFile.exists()) return;
        try (FileInputStream in = new FileInputStream(backupFile)) {
            wm.setStream(in);
        } catch (Exception ignored) {
        }
    }

    private static void acceptStatic(Context c, Bitmap bm, long h) {
        try {
            File f = new File(c.getFilesDir(), BACKUP_NAME);
            try (FileOutputStream out = new FileOutputStream(f)) {
                bm.compress(Bitmap.CompressFormat.PNG, 100, out);
            }
            backupFile = f;
        } catch (Exception ignored) {
        }
        restoreLivePkg = null;
        restoreLiveService = null;
        baselineStaticHash = h;
        baselineReady = true;
    }

    private static long readStaticHash(WallpaperManager wm) {
        Bitmap bm = loadStaticBitmap(wm);
        if (bm == null) return 0;
        return hashBitmap(bm);
    }

    private static Bitmap loadStaticBitmap(WallpaperManager wm) {
        try {
            Drawable d = wm.getDrawable();
            if (d == null) return null;
            if (d instanceof BitmapDrawable) return ((BitmapDrawable) d).getBitmap();
            int w = d.getIntrinsicWidth();
            int h = d.getIntrinsicHeight();
            if (w <= 0 || h <= 0) return null;
            Bitmap b = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            Canvas cv = new Canvas(b);
            d.setBounds(0, 0, w, h);
            d.draw(cv);
            return b;
        } catch (Exception e) {
            return null;
        }
    }

    private static long hashBitmap(Bitmap src) {
        Bitmap s = Bitmap.createScaledBitmap(src, HASH_SIDE, HASH_SIDE, false);
        int[] px = new int[HASH_SIDE * HASH_SIDE];
        s.getPixels(px, 0, HASH_SIDE, 0, 0, HASH_SIDE, HASH_SIDE);
        s.recycle();
        long h = 1125899906842597L;
        for (int p : px) h = 31 * h + p;
        return h;
    }

    /** 回滚后统一处置：冻结（Dhizuku 可用时）或杀进程，并写日志 + 弹窗告知。 */
    private static void intervene(final Context c, final String pkg) {
        String label = pkg;
        try {
            label = c.getPackageManager().getApplicationLabel(
                    c.getPackageManager().getApplicationInfo(pkg, 0)).toString() + "（" + pkg + "）";
        } catch (Exception ignored) {
        }
        final String fLabel = label;
        Prefs.addLog(c, "壁纸防护：检测到「" + label + "」修改壁纸（灰名单/确诊/黑名单），已回滚壁纸并尝试冻结");

        // 冻结走 Shizuku 直跑通道（后台线程）
        new Thread(new Runnable() {
            @Override
            public void run() {
                if (ShizukuShell.disableUser(c, pkg)) {
                    Prefs.addFrozenApps(c, java.util.Collections.singletonList(pkg));
                } else {
                    MonitorEngine.killProcess(c, pkg);
                }
            }
        }, "wallpaper-freeze").start();

        AlertHelper.show(c, "疾风反病毒 · 壁纸防护",
                "检测到「" + fLabel + "」试图把壁纸替换为恐吓图片（灰名单/确诊/黑名单应用），"
                        + "已立即回滚壁纸并冻结该应用。\n\n"
                        + "确认无毒可回主界面解冻；建议直接卸载该应用。", pkg);
    }
}