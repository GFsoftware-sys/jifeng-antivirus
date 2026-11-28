#!/system/bin/sh
# 疾风防护增强 · 单轮巡检（AxManager 插件，ADB shell 权限）
MODDIR=${0%/*}
PKG=com.claire.guard
ACC="$PKG/com.claire.guard.AutoGrantService"
BASE=/sdcard/Android/media/com.claire.guard/jifeng
CMDDIR=$BASE/cmd
RESDIR=$BASE/result
BLACKLIST=$BASE/blacklist.txt
SUSPECTS=$BASE/suspects.txt
PERSIST=$BASE/persist.txt
STATE=$BASE/.pkgstate
NOW=$(/system/bin/date +%s 2>/dev/null)
[ -z "$NOW" ] && NOW=0

[ -f "$MODDIR/disable" ] && exit 0

# ---------- 0. 运行开关（主程序写入；关闭防护后插件同步停用） ----------
CONF="$BASE/plugin.conf"
ENABLED=1
KILL_BEHAVIOR=0
BEHAVIOR_THRESHOLD=5
# 达到该次数仍自启：冻结 + 循环强停，并通知主程序强制卸载
QUARANTINE_UPGRADE=1
QUARANTINE_THRESHOLD=10
PROTECT_A11Y=1
PROTECT_SYSTEM=1
KEEP_ALIVE=1
REVIVE_INTERVAL=120
[ -f "$CONF" ] && . "$CONF"

# ---------- 1. 主进程保活（只保活，不抢前台） ----------
is_alive() {
    /system/bin/pidof "$PKG" >/dev/null 2>&1 && return 0
    # pidof 在部分 ROM 上不可用/被限制，用完整命令行兜底
    /system/bin/ps -A -o ARGS 2>/dev/null \
        | /system/bin/grep -q -E "^${PKG}([[:space:]]|$)" && return 0
    return 1
}

if [ "$ENABLED" = "1" ] && [ "$KEEP_ALIVE" = "1" ]; then
    if ! is_alive; then
        # 已经在前台就绝不重复拉起（pidof 不可靠时用顶层 Activity 兜底判断）
        TOP=$(/system/bin/dumpsys activity activities 2>/dev/null | /system/bin/grep -m1 'mResumedActivity')
        case "$TOP" in
            *"$PKG"*) ;;
            *)
                LAST_REVIVE=$(/system/bin/cat "$BASE/.lastrevive" 2>/dev/null)
                [ -z "$LAST_REVIVE" ] && LAST_REVIVE=0
                # 复活节流：默认 2 分钟内最多一次，避免崩溃循环把界面反复顶到前台
                if [ $((NOW - LAST_REVIVE)) -ge "$REVIVE_INTERVAL" ]; then
                    # 优先只拉起前台服务：主进程活过来，但用户当前界面不被切走
                    /system/bin/am start-foreground-service -n "$PKG/.MonitorService" >/dev/null 2>&1
                    if ! is_alive; then
                        # 服务也起不来时才退回 Activity，且仅亮屏时执行
                        AWAKE=$(/system/bin/dumpsys power 2>/dev/null | /system/bin/grep -m1 'mWakefulness=Awake')
                        if [ -n "$AWAKE" ]; then
                            /system/bin/am start -n "$PKG/.MainActivity" >/dev/null 2>&1
                        fi
                    fi
                    echo "$NOW" > "$BASE/.lastrevive" 2>/dev/null
                fi
                ;;
        esac
    fi
fi

# ---------- 2. 无障碍服务守护 ----------
if [ "$ENABLED" = "1" ] && [ "$PROTECT_A11Y" = "1" ]; then
    CUR=$(/system/bin/settings get secure enabled_accessibility_services 2>/dev/null)
    [ "$CUR" = "null" ] && CUR=""
    case "$CUR" in
        *"$ACC"*) ;;
        *) /system/bin/settings put secure enabled_accessibility_services "${CUR:+$CUR:}$ACC" >/dev/null 2>&1 ;;
    esac
    [ "$(/system/bin/settings get secure accessibility_enabled 2>/dev/null)" = "1" ] || \
        /system/bin/settings put secure accessibility_enabled 1 >/dev/null 2>&1
fi

# ---------- 3. 系统核心应用恢复（60 秒节流） ----------
if [ "$ENABLED" = "1" ] && [ "$PROTECT_SYSTEM" = "1" ]; then
    LAST_RESTORE=$(/system/bin/cat "$BASE/.lastrestore" 2>/dev/null)
    [ -z "$LAST_RESTORE" ] && LAST_RESTORE=0
    if [ $((NOW - LAST_RESTORE)) -ge 60 ]; then
        for p in com.android.settings com.android.systemui com.android.packageinstaller \
                 com.android.permissioncontroller com.android.launcher3 \
                 com.android.documentsui com.android.providers.downloads \
                 com.android.providers.media.module; do
            /system/bin/pm enable "$p" >/dev/null 2>&1
            /system/bin/pm unsuspend --user 0 "$p" >/dev/null 2>&1
            /system/bin/pm install-existing "$p" >/dev/null 2>&1
        done
        /system/bin/pm enable "$PKG/com.claire.guard.ShieldAdminReceiver" >/dev/null 2>&1
        echo "$NOW" > "$BASE/.lastrestore" 2>/dev/null
    fi
fi

# ---------- 4. 处置与恢复 ----------
# 封堵：disable-user 优先（组件级禁用，最彻底），系统拒绝时退回 suspend
block_pkg() {
    p=$1
    [ -z "$p" ] && return 1
    /system/bin/pm disable-user --user 0 "$p" >/dev/null 2>&1
    if ! /system/bin/pm list packages -d 2>/dev/null | /system/bin/grep -qx "package:$p"; then
        /system/bin/pm suspend --user 0 "$p" >/dev/null 2>&1
    fi
    /system/bin/am force-stop "$p" >/dev/null 2>&1
    /system/bin/appops set "$p" SYSTEM_ALERT_WINDOW deny >/dev/null 2>&1
    /system/bin/appops set "$p" RUN_IN_BACKGROUND deny >/dev/null 2>&1
    /system/bin/appops set "$p" RUN_ANY_IN_BACKGROUND deny >/dev/null 2>&1
    /system/bin/appops set "$p" START_FOREGROUND deny >/dev/null 2>&1
    /system/bin/pm revoke "$p" android.permission.READ_SMS >/dev/null 2>&1
    /system/bin/pm revoke "$p" android.permission.SEND_SMS >/dev/null 2>&1
    /system/bin/pm revoke "$p" android.permission.CALL_PHONE >/dev/null 2>&1
    /system/bin/pm revoke "$p" android.permission.READ_CONTACTS >/dev/null 2>&1
    /system/bin/pm revoke "$p" android.permission.READ_CALL_LOG >/dev/null 2>&1
    /system/bin/pm revoke "$p" android.permission.READ_EXTERNAL_STORAGE >/dev/null 2>&1
    # 网络熔断：限制后台流量，阻断上传隐私与下载二阶段载荷
    UID=$(/system/bin/dumpsys package "$p" 2>/dev/null | /system/bin/grep -m1 'userId=' | /system/bin/sed 's/.*userId=\([0-9]*\).*/\1/')
    [ -n "$UID" ] && /system/bin/cmd netpolicy add restrict-background "$UID" >/dev/null 2>&1
    return 0
}

restore_pkg() {
    p=$1
    [ -z "$p" ] && return 1
    /system/bin/pm enable "$p" >/dev/null 2>&1
    /system/bin/pm unsuspend --user 0 "$p" >/dev/null 2>&1
    /system/bin/pm install-existing "$p" >/dev/null 2>&1
    return 0
}

# 升级处置：同一可疑应用被拦截后仍反复自启达到阈值，
# 冻结（disable-user/suspend）+ 循环强停，并通知主程序强制卸载。
quarantine_pkg() {
    p=$1
    [ -z "$p" ] && return 1
    block_pkg "$p"
    (
        i=0
        while [ $i -lt 5 ]; do
            /system/bin/am force-stop --user 0 "$p" >/dev/null 2>&1
            i=$((i+1))
            /system/bin/sleep 1
        done
    ) &
    echo "$NOW quarantine $p" >> "$BASE/quarantine.log" 2>/dev/null
    /system/bin/am broadcast -a com.claire.guard.action.PLUGIN_ALERT \
        -n com.claire.guard/com.claire.guard.GuardAlertReceiver \
        --user 0 \
        --es type quarantine \
        --es pkg "$p" \
        --es reason "可疑应用被拦截后仍反复自启（达到 ${QUARANTINE_THRESHOLD} 次），插件已冻结并循环强停，主程序将强制卸载" \
        --include-stopped-packages >/dev/null 2>&1
}

# ---------- 4.5 文件蜜罐：inotifyd 事件标记 ----------
if [ "$ENABLED" = "1" ] && [ -s "$BASE/.honey_hit" ]; then
    EV=$(/system/bin/cat "$BASE/.honey_hit" 2>/dev/null)
    /system/bin/rm -f "$BASE/.honey_hit" 2>/dev/null
    case "$EV" in
        *n*|*c*|*m*|*MODIFY*)
            /system/bin/am broadcast -a com.claire.guard.action.PLUGIN_ALERT \
                -n com.claire.guard/com.claire.guard.GuardAlertReceiver \
                --user 0 \
                --es type honey \
                --es reason "蜜罐目录出现文件变动（$EV），可能有勒索加密行为" \
                --include-stopped-packages >/dev/null 2>&1
            echo "$NOW honey $EV" >> "$BASE/block.log" 2>/dev/null
            ;;
    esac
fi

# ---------- 5. 特权命令通道（显式请求，始终处理） ----------
if [ -d "$CMDDIR" ]; then
    if [ ! -d "$RESDIR" ]; then /system/bin/mkdir -p "$RESDIR" >/dev/null 2>&1; fi
    for f in "$CMDDIR"/*.cmd; do
        [ -f "$f" ] || continue
        line=$(/system/bin/head -n 1 "$f" 2>/dev/null)
        action=$(/system/bin/echo "$line" | /system/bin/cut -d'|' -f1)
        target=$(/system/bin/echo "$line" | /system/bin/cut -d'|' -f2)
        res="FAIL:unknown"
        case "$action" in
            setdo)
                out=$(/system/bin/dpm set-device-owner "$target" 2>&1)
                case "$out" in
                    *Success*)
                        # 不轻信 dpm 输出：再查一次设备主人组件，避免"显示成功但没设上"
                        owners=$(/system/bin/dpm list-owners 2>/dev/null)
                        [ -z "$owners" ] && owners=$(/system/bin/dumpsys device_policy 2>/dev/null | /system/bin/grep -i "Device Owner")
                        case "$owners" in
                            *com.claire.guard*) res="OK" ;;
                            *) res="FAIL:not_owner" ;;
                        esac
                        ;;
                    *) res="FAIL:$out" ;;
                esac
                ;;
            kill)
                /system/bin/am force-stop "$target" >/dev/null 2>&1
                res="OK"
                ;;
            suspend)
                if /system/bin/pm suspend --user 0 "$target" >/dev/null 2>&1; then res="OK"; else res="FAIL:suspend"; fi
                ;;
            unsuspend)
                if /system/bin/pm unsuspend --user 0 "$target" >/dev/null 2>&1; then res="OK"; else res="FAIL:unsuspend"; fi
                ;;
            block)
                if block_pkg "$target"; then res="OK"; else res="FAIL:block"; fi
                ;;
            persist)
                if block_pkg "$target"; then
                    /system/bin/grep -qx "$target" "$PERSIST" 2>/dev/null || echo "$target" >> "$PERSIST"
                    res="OK"
                else
                    res="FAIL:persist"
                fi
                ;;
            release)
                if [ -f "$PERSIST" ]; then
                    /system/bin/grep -vxF "$target" "$PERSIST" > "$PERSIST.tmp" 2>/dev/null
                    /system/bin/mv -f "$PERSIST.tmp" "$PERSIST" 2>/dev/null
                fi
                restore_pkg "$target"
                res="OK"
                ;;
            releaseall)
                if [ -f "$PERSIST" ]; then
                    while IFS= read -r p; do
                        [ -z "$p" ] && continue
                        restore_pkg "$p"
                    done < "$PERSIST"
                    /system/bin/rm -f "$PERSIST" 2>/dev/null
                fi
                res="OK"
                ;;
            uninstall)
                if /system/bin/pm uninstall --user 0 "$target" >/dev/null 2>&1; then res="OK"; else res="FAIL:uninstall"; fi
                ;;
            restore)
                restore_pkg "$target"
                res="OK"
                ;;
        esac
        name=$(/system/bin/basename "$f" .cmd)
        echo "$res" > "$RESDIR/$name.txt" 2>/dev/null
        /system/bin/rm -f "$f" 2>/dev/null
    done
fi

# ---------- 6. 持久压制：被处置过的应用若自行恢复，重新压回去（30 秒节流） ----------
if [ "$ENABLED" = "1" ]; then
    LAST_PERSIST=$(/system/bin/cat "$BASE/.lastpersist" 2>/dev/null)
    [ -z "$LAST_PERSIST" ] && LAST_PERSIST=0
    if [ -s "$PERSIST" ] && [ $((NOW - LAST_PERSIST)) -ge 30 ]; then
        INSTALLED=$(/system/bin/pm list packages 2>/dev/null)
        DISABLED=$(/system/bin/pm list packages -d 2>/dev/null)
        while IFS= read -r p; do
            [ -z "$p" ] && continue
            case "$INSTALLED" in
                *"package:$p"*) ;;
                *) continue ;;
            esac
            case "$DISABLED" in
                *"package:$p"*) ;;
                *) block_pkg "$p" ;;
            esac
        done < "$PERSIST"
        echo "$NOW" > "$BASE/.lastpersist" 2>/dev/null
    fi
fi

# ---------- 6.5 行为监控（默认关闭；只处理疾风判定的可疑应用） ----------
if [ "$ENABLED" = "1" ] && [ "$KILL_BEHAVIOR" = "1" ]; then
    LAST_BEHAVE=$(/system/bin/cat "$BASE/.lastbehave" 2>/dev/null)
    [ -z "$LAST_BEHAVE" ] && LAST_BEHAVE=0
    if [ $((NOW - LAST_BEHAVE)) -ge 30 ]; then
        EVENTS=$(/system/bin/logcat -b events -d -t 400 2>/dev/null | /system/bin/grep 'am_proc_start')
        if [ -n "$EVENTS" ]; then
            COUNT=$(echo "$EVENTS" | /system/bin/sed 's/.*am_proc_start: \[[0-9]*,\([0-9]*\),[0-9]*,\([^,]*\).*/\2/' | /system/bin/sort | /system/bin/uniq -c | /system/bin/sort -rn)
            echo "$COUNT" | while read -r n p; do
                [ -z "$p" ] && continue
                [ "$n" -ge "$BEHAVIOR_THRESHOLD" ] 2>/dev/null || continue
                case "$p" in com.claire.guard|android|com.android.systemui|com.android.settings) continue ;; esac
                # 只有疾风已经判定可疑的包才允许按自启次数封堵
                [ -f "$SUSPECTS" ] && /system/bin/grep -qx "$p" "$SUSPECTS" 2>/dev/null || continue
                # 达到升级阈值：冻结 + 循环强停 + 通知主程序强制卸载（只做一次）
                if [ "$QUARANTINE_UPGRADE" = "1" ] && [ "$n" -ge "$QUARANTINE_THRESHOLD" ] 2>/dev/null; then
                    if ! /system/bin/grep -qx "$p" "$BASE/.quarantined" 2>/dev/null; then
                        echo "$p" >> "$BASE/.quarantined"
                        quarantine_pkg "$p"
                    fi
                    continue
                fi
                if ! /system/bin/grep -qx "$p" "$BASE/.behave_alerted" 2>/dev/null; then
                    echo "$p" >> "$BASE/.behave_alerted"
                    block_pkg "$p"
                    echo "$NOW behavior $p x$n" >> "$BASE/block.log" 2>/dev/null
                    /system/bin/am broadcast -a com.claire.guard.action.PLUGIN_ALERT \
                        -n com.claire.guard/com.claire.guard.GuardAlertReceiver \
                        --user 0 \
                        --es type behavior \
                        --es pkg "$p" \
                        --es reason "插件行为监控：可疑应用短时间内自启 $n 次，已 disable-user 封堵" \
                        --include-stopped-packages >/dev/null 2>&1
                fi
            done
            # 告警名单超过 100 行时清空，避免无限增长
            if [ "$(/system/bin/wc -l < "$BASE/.behave_alerted" 2>/dev/null)" -gt 100 ]; then
                /system/bin/rm -f "$BASE/.behave_alerted" 2>/dev/null
            fi
            if [ "$(/system/bin/wc -l < "$BASE/.quarantined" 2>/dev/null)" -gt 100 ]; then
                /system/bin/rm -f "$BASE/.quarantined" 2>/dev/null
            fi
        fi
        echo "$NOW" > "$BASE/.lastbehave" 2>/dev/null
    fi
fi

# ---------- 7. 安装监控：新装且命中黑名单立即封堵（30 秒节流） ----------
if [ "$ENABLED" = "1" ] && [ -f "$BLACKLIST" ]; then
    LAST_SCAN=$(/system/bin/cat "$BASE/.lastscan" 2>/dev/null)
    [ -z "$LAST_SCAN" ] && LAST_SCAN=0
    if [ $((NOW - LAST_SCAN)) -ge 30 ]; then
        /system/bin/pm list packages -3 2>/dev/null | /system/bin/sed 's/^package://' | /system/bin/sort > "$STATE.new" 2>/dev/null
        if [ -s "$STATE" ] && [ -s "$STATE.new" ]; then
            NEW=$(/system/bin/grep -vxF -f "$STATE" "$STATE.new" 2>/dev/null)
            for p in $NEW; do
                if /system/bin/grep -qx "$p" "$BLACKLIST" 2>/dev/null; then
                    block_pkg "$p"
                    echo "$NOW blocked $p" >> "$BASE/block.log" 2>/dev/null
                    /system/bin/am broadcast -a com.claire.guard.action.PLUGIN_ALERT \
                        -n com.claire.guard/com.claire.guard.GuardAlertReceiver \
                        --user 0 \
                        --es pkg "$p" \
                        --es reason "新装应用命中黑名单，插件已 disable-user 封堵并吊销危险权限" \
                        --include-stopped-packages >/dev/null 2>&1
                fi
            done
        fi
        /system/bin/mv -f "$STATE.new" "$STATE" 2>/dev/null
        echo "$NOW" > "$BASE/.lastscan" 2>/dev/null
    fi
fi

exit 0
