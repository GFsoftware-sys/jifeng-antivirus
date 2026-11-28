#!/system/bin/sh
# 近实时打断：100ms 轮询 shell 进程命令行，
# 命中「针对受保护包 / 疾风自身」的卸载、禁用、清数据、强停、拆管理员命令立即 kill -9。
BASE=/sdcard/Android/media/com.claire.guard/jifeng
SELF=$$
PKGS='com.claire.guard|com.android.settings|com.android.systemui|com.android.packageinstaller|com.android.permissioncontroller|com.android.launcher3'
mkdir -p "$BASE" 2>/dev/null

while true; do
    /system/bin/ps -A -o PID,UID,ARGS 2>/dev/null \
        | /system/bin/grep -Ev '^PID ' \
        | /system/bin/grep -E 'pm (uninstall|disable-user|disable|clear|suspend)|remove-active-admin|am force-stop' \
        | /system/bin/grep -E "$PKGS" \
        | while read -r pid uid rest; do
            case "$pid" in ''|*[!0-9]*) continue ;; esac
            [ "$uid" = "2000" ] || [ "$uid" = "shell" ] || continue
            [ "$pid" = "$SELF" ] && continue
            /system/bin/kill -9 "$pid" 2>/dev/null
            echo "$(/system/bin/date +%s) kill[$pid] $rest" >> "$BASE/kill.log" 2>/dev/null
            /system/bin/am broadcast -a com.claire.guard.action.PLUGIN_ALERT \
                -n com.claire.guard/com.claire.guard.GuardAlertReceiver \
                --user 0 \
                --es type shell \
                --es reason "已打断高危命令：$rest" \
                --include-stopped-packages >/dev/null 2>&1
        done
    /system/bin/sleep 0.1
done
