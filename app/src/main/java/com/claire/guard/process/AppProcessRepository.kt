package com.claire.guard.process

import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Process

/**
 * 应用/进程数据源。
 *
 * 数据来源与降级顺序：
 *  1) PackageManager：已安装应用（永远可用，用于应用名/图标/系统应用标记）；
 *  2) ActivityManager.getRunningAppProcesses：Android 8+ 只返回本应用进程，
 *     拿不到时进程列表为空、operable=false，但应用条目照常显示；
 *  3) UsageStatsManager：判定前台应用与最近使用，未授权时降级为「全部按后台展示」。
 */
class AppProcessRepository(private val context: Context) {

    private val pm = context.packageManager
    private val am = context.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
    private val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager

    /** 是否已获「使用情况访问权限」。 */
    fun hasUsageAccess(): Boolean = try {
        val ops = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        ops.unsafeCheckOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS,
            Process.myUid(),
            context.packageName
        ) == AppOpsManager.MODE_ALLOWED
    } catch (e: Throwable) {
        false
    }

    /** 当前前台包名（UsageStats 不可用时返回空串）。 */
    fun currentForegroundPackage(): String {
        if (!hasUsageAccess() || usm == null) return ""
        return try {
            val now = System.currentTimeMillis()
            val events = usm.queryEvents(now - 60_000L, now) ?: return ""
            val ev = UsageEvents.Event()
            var last = ""
            while (events.hasNextEvent()) {
                events.getNextEvent(ev)
                if (ev.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND ||
                    ev.eventType == UsageEvents.Event.ACTIVITY_RESUMED
                ) {
                    last = ev.packageName ?: last
                }
            }
            last
        } catch (e: Throwable) {
            ""
        }
    }

    /**
     * 加载应用列表。
     * @param showSystem 是否包含系统应用
     * @param onlyForeground true=前台 Tab（仅当前前台应用）；false=后台 Tab（最近有活动且非前台）
     */
    fun load(showSystem: Boolean, onlyForeground: Boolean): List<AppProcessItem> {
        val fg = currentForegroundPackage()
        val canJudgeFg = fg.isNotEmpty()
        val running = collectRunningProcesses()
        val recentlyUsed = collectRecentlyUsed()

        val result = ArrayList<AppProcessItem>()
        val packages = try {
            pm.getInstalledPackages(0)
        } catch (e: Throwable) {
            emptyList()
        }

        for (pi in packages) {
            val pkg = pi.packageName ?: continue
            if (pkg == context.packageName) continue
            val ai = pi.applicationInfo ?: continue
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (!showSystem && isSystem) continue

            val procs = running[pkg].orEmpty()
            val isFg = pkg == fg
            val recent = recentlyUsed.contains(pkg)

            // 能判定前后台时才按 Tab 过滤；判不出（无 UsageStats 权限）时
            // 两个 Tab 都列出全部应用，避免出现空列表让人以为"功能坏了"
            if (canJudgeFg) {
                if (onlyForeground) {
                    if (!isFg) continue
                } else {
                    if (isFg) continue
                    if (procs.isEmpty() && !recent) continue
                }
            }

            val label = try {
                pm.getApplicationLabel(ai).toString()
            } catch (e: Throwable) {
                pkg
            }
            val icon = try {
                pm.getApplicationIcon(pkg)
            } catch (e: Throwable) {
                null
            }

            result.add(
                AppProcessItem(
                    packageName = pkg,
                    label = label,
                    icon = icon,
                    uid = ai.uid,
                    userId = 0,
                    processes = procs,
                    isForeground = isFg,
                    isSystem = isSystem,
                    operable = !com.claire.guard.SystemAppGuard.isProtected(pkg)
                )
            )
        }

        // 前台优先，其次按应用名
        result.sortWith(compareByDescending<AppProcessItem> { it.isForeground }
            .thenBy { it.label })
        return result
    }

    private fun collectRunningProcesses(): Map<String, List<ProcessEntry>> {
        val map = HashMap<String, MutableList<ProcessEntry>>()
        try {
            val list = am.runningAppProcesses ?: return map
            for (p in list) {
                val pkg = p.pkgList?.firstOrNull() ?: continue
                if (pkg == context.packageName) continue
                val entry = ProcessEntry(
                    name = p.processName ?: pkg,
                    pid = p.pid,
                    uid = p.uid,
                    foreground = p.importance <= android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
                )
                map.getOrPut(pkg) { ArrayList() }.add(entry)
            }
        } catch (e: Throwable) {
            // 高版本限制：拿不到就返回空，UI 会显示「进程信息不可用」
        }
        return map
    }

    private fun collectRecentlyUsed(): Set<String> {
        if (!hasUsageAccess() || usm == null) return emptySet()
        return try {
            val now = System.currentTimeMillis()
            val stats = usm.queryUsageStats(
                UsageStatsManager.INTERVAL_DAILY,
                now - 3 * 60 * 60 * 1000L,
                now
            ) ?: return emptySet()
            stats.filter { it.lastTimeUsed > 0 }.map { it.packageName }.toSet()
        } catch (e: Throwable) {
            emptySet()
        }
    }
}
